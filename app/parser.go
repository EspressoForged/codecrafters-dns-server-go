package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// parseHeader parses the header from a byte slice.
// It's called by DNSMessage.UnmarshalBinary.
func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(HEADER_SIZE) { // Constant from constants.go
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, HEADER_SIZE, len(buffer))
	}
	r := bytes.NewReader(buffer[:HEADER_SIZE])
	var header DNSHeader // Type from types.go
	var flags1, flags2 uint8

	// Errors from binary.Read are not explicitly checked here for brevity,
	// assuming r is a fixed-size reader from a slice of correct length.
	// Robust code might check each call.
	_ = binary.Read(r, binary.BigEndian, &header.ID)
	_ = binary.Read(r, binary.BigEndian, &flags1)
	_ = binary.Read(r, binary.BigEndian, &flags2)
	_ = binary.Read(r, binary.BigEndian, &header.QDCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ANCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.NSCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ARCOUNT)

	header.QR = flags1 >> 7
	header.OPCODE = (flags1 >> 3) & 0x0F
	header.AA = (flags1 >> 2) & 0x01
	header.TC = (flags1 >> 1) & 0x01
	header.RD = flags1 & 0x01
	header.RA = flags2 >> 7
	header.Z = (flags2 >> 4) & 0x07
	header.RCODE = flags2 & 0x0F
	return header, nil
}

// encodeDomainName serializes a domain name string into the DNS wire format.
// Called by serialize methods of DNSQuestion and DNSResourceRecord.
func encodeDomainName(name string) ([]byte, error) {
	if len(name) > maxDomainNameLength && name != "." { // Constants from constants.go
		return nil, fmt.Errorf("%w: '%s' (%d chars)", errDomainNameTooLong, name, len(name))
	}
	if name == "." {
		return []byte{domainNameLabelTerminator}, nil
	}

	buffer := new(bytes.Buffer)
	labels := strings.Split(name, ".")
	for _, label := range labels {
		labelLen := len(label)
		if labelLen == 0 && name != "." {
			continue
		}
		if labelLen > maxLabelLength {
			return nil, fmt.Errorf("%w: label '%s' length %d exceeds %d", errLabelLengthInvalid, label, labelLen, maxLabelLength)
		}
		buffer.WriteByte(byte(labelLen))
		buffer.WriteString(label)
	}
	buffer.WriteByte(domainNameLabelTerminator)
	return buffer.Bytes(), nil
}

// parseDomainName parses a domain name from the reader, handling labels and pointers.
// 'r' is the reader for the current section of the DNS message.
// 'fullMessage' is the complete original DNS message byte slice, used for resolving pointers.
func parseDomainName(r *bytes.Reader, fullMessage []byte) (string, error) {
	labels := []string{}
	recursionDepth := 0 // To protect against pointer loops

	for recursionDepth < maxDNSRecursionDepth { // Constant from constants.go
		if r.Len() == 0 {
			return "", fmt.Errorf("%w: unexpected end of message while reading domain name length/pointer", io.ErrUnexpectedEOF)
		}
		lengthByte, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("reading label length/pointer: %w", err)
		}

		if lengthByte == domainNameLabelTerminator { // Constant from constants.go
			break // End of name found
		}

		if lengthByte&domainNamePointerMask == domainNamePointerMask { // Constant from constants.go
			if r.Len() < 1 {
				return "", fmt.Errorf("%w: reading second byte of pointer offset", io.ErrUnexpectedEOF)
			}
			offsetByte2, err := r.ReadByte()
			if err != nil {
				return "", fmt.Errorf("reading second byte of pointer: %w", err)
			}
			pointerVal := int(binary.BigEndian.Uint16([]byte{lengthByte &^ domainNamePointerMask, offsetByte2}))

			if pointerVal >= len(fullMessage) {
				return "", fmt.Errorf("%w: pointer offset %d exceeds full message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			pointerReader := bytes.NewReader(fullMessage[pointerVal:])
			pointedName, err := parseDomainName(pointerReader, fullMessage) // Recursive call
			if err != nil {
				return "", fmt.Errorf("following pointer to offset %d within full message: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			goto EndParseDomainName
		}

		labelLength := int(lengthByte)
		if labelLength == 0 { // Defensive check
			break
		}
		if labelLength > maxLabelLength {
			return "", fmt.Errorf("%w: label length %d exceeds max %d", errLabelLengthInvalid, labelLength, maxLabelLength)
		}
		if r.Len() < labelLength {
			return "", fmt.Errorf("%w: for label data of length %d", io.ErrUnexpectedEOF, labelLength)
		}
		labelData := make([]byte, labelLength)
		if _, err := io.ReadFull(r, labelData); err != nil {
			return "", fmt.Errorf("reading label data (length %d): %w", labelLength, err)
		}
		labels = append(labels, string(labelData))
		recursionDepth++
	}

	if recursionDepth >= maxDNSRecursionDepth {
		return "", errMaxRecursionReached
	}

EndParseDomainName:
	if len(labels) == 0 {
		return ".", nil // Root domain
	}
	fullName := strings.Join(labels, ".")
	if len(fullName) > maxDomainNameLength {
		return "", fmt.Errorf("%w: reconstructed name '%s' (%d chars) exceeds max %d", errDomainNameTooLong, fullName, len(fullName), maxDomainNameLength)
	}
	return fullName, nil
}

// parseQuestions parses the question section of a DNS message.
// Called by DNSMessage.UnmarshalBinary.
func parseQuestions(r *bytes.Reader, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, error) {
	questions := make([]DNSQuestion, 0, numQuestions) // Type from types.go
	for i := uint16(0); i < numQuestions; i++ {
		if r.Len() < 1+4 && numQuestions > 0 { // Min 1 byte for name (terminator) + 4 for type/class
			return nil, fmt.Errorf("%w: insufficient data for question %d (need at least 5 bytes, got %d)", errBufferTooShort, i+1, r.Len())
		}

		domainName, err := parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading name for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("parsing name for question %d: %w", i+1, err)
		}

		var qType, qClass uint16
		if err := binary.Read(r, binary.BigEndian, &qType); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QTYPE for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QTYPE for question %d: %w", i+1, err)
		}
		if err := binary.Read(r, binary.BigEndian, &qClass); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QCLASS for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QCLASS for question %d: %w", i+1, err)
		}
		questions = append(questions, DNSQuestion{Name: domainName, Type: qType, Class: qClass})
	}
	return questions, nil
}

// parseResourceRecords parses a section of resource records.
// Called by DNSMessage.UnmarshalBinary.
func parseResourceRecords(r *bytes.Reader, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, error) {
	records := make([]DNSResourceRecord, 0, numRecords) // Type from types.go
	for i := uint16(0); i < numRecords; i++ {
		var rrName string
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16
		var rrRData []byte
		var err error
		var n int
		var readErr error

		if r.Len() < 1+10 && numRecords > 0 { // Min 1 byte name + 10 bytes fixed fields
			fmt.Printf("Warning: Expected %d RRs, but reader has insufficient data (%d bytes) for RR %d. Parsed %d records.\n", numRecords, r.Len(), i+1, len(records))
			break
		}

		rrName, err = parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Printf("Warning: EOF/UnexpectedEOF while parsing name for RR %d. Parsed %d records.\n", i+1, len(records))
				break
			}
			return nil, fmt.Errorf("parsing name for RR %d: %w", i+1, err)
		}

		if err = binary.Read(r, binary.BigEndian, &rrType); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrClass); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrTTL); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrRDLength); err != nil {
			goto ReadRRError
		}

		if r.Len() < int(rrRDLength) {
			fmt.Printf("Warning: Insufficient data for RDATA (expected %d, got %d) for RR %d ('%s'). Parsed %d records.\n", rrRDLength, r.Len(), i+1, rrName, len(records))
			break
		}
		rrRData = make([]byte, rrRDLength)
		n, readErr = r.Read(rrRData)
		if readErr != nil {
			return nil, fmt.Errorf("reading RDATA (length %d) for RR %d ('%s'): %w", rrRDLength, i+1, rrName, readErr)
		}
		if n != int(rrRDLength) {
			return nil, fmt.Errorf("short read for RDATA of RR %d ('%s'): got %d, want %d", i+1, rrName, n, rrRDLength)
		}
		records = append(records, DNSResourceRecord{
			Name: rrName, Type: rrType, Class: rrClass, TTL: rrTTL, RDLength: rrRDLength, RData: rrRData,
		})
		continue

	ReadRRError:
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Printf("Warning: EOF/UnexpectedEOF while reading fixed fields for RR %d ('%s'). Parsed %d records.\n", i+1, rrName, len(records))
			break
		}
		return nil, fmt.Errorf("reading fixed fields for RR %d ('%s'): %w", i+1, rrName, err)
	}
	return records, nil
}
