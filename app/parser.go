package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
)

// parseHeader parses the DNS message header from the beginning of a byte slice.
func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(headerSize) {
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, headerSize, len(buffer))
	}

	r := bytes.NewReader(buffer[:headerSize])
	var header DNSHeader
	var flags1, flags2 uint8

	if err := binary.Read(r, binary.BigEndian, &header.ID); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read header ID: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &flags1); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read flags1: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &flags2); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read flags2: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &header.QDCOUNT); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read header QDCOUNT: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &header.ANCOUNT); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read header ANCOUNT: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &header.NSCOUNT); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read header NSCOUNT: %w", err)
	}
	if err := binary.Read(r, binary.BigEndian, &header.ARCOUNT); err != nil {
		return DNSHeader{}, fmt.Errorf("failed to read header ARCOUNT: %w", err)
	}

	header.QR = flags1 >> 7
	header.OPCODE = (flags1 >> 3) & 0x0F
	header.AA = (flags1 >> 2) & 0x01
	header.TC = (flags1 >> 1) & 0x01
	header.RD = flags1 & 0x01
	header.RA = flags2 >> 7
	header.Z = (flags2 >> 4) & 0x07
	// Cast the parsed 4-bit value to the custom RCode type.
	header.RCODE = RCode(flags2 & 0x0F)

	return header, nil
}

// encodeDomainName serializes a human-readable domain name string into the DNS wire format.
func encodeDomainName(name string) ([]byte, error) {
	if len(name) > maxDomainNameLength && name != "." {
		return nil, fmt.Errorf("%w: input name string '%s' (%d chars) exceeds max %d", errDomainNameTooLong, name, len(name), maxDomainNameLength)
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
			return nil, fmt.Errorf("%w: label '%s' length %d exceeds max %d", errLabelLengthInvalid, label, labelLen, maxLabelLength)
		}
		buffer.WriteByte(byte(labelLen))
		buffer.WriteString(label)
	}
	buffer.WriteByte(domainNameLabelTerminator)

	return buffer.Bytes(), nil
}

// parseDomainName parses a domain name from a bytes.Reader, handling compression pointers.
func parseDomainName(r *bytes.Reader, fullMessage []byte) (string, error) {
	labels := []string{}
	recursionDepth := 0

	for recursionDepth < maxDNSRecursionDepth {
		if r.Len() == 0 {
			return "", fmt.Errorf("%w: unexpected end of message while reading domain name", io.ErrUnexpectedEOF)
		}
		lengthByte, _ := r.ReadByte()

		if lengthByte == domainNameLabelTerminator {
			break
		}

		if lengthByte&domainNamePointerMask == domainNamePointerMask {
			if r.Len() < 1 {
				return "", fmt.Errorf("%w: reading second byte of pointer offset", io.ErrUnexpectedEOF)
			}
			offsetByte2, _ := r.ReadByte()
			pointerVal := int(binary.BigEndian.Uint16([]byte{lengthByte &^ domainNamePointerMask, offsetByte2}))

			if pointerVal >= len(fullMessage) {
				return "", fmt.Errorf("%w: pointer offset %d exceeds message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			pointerReader := bytes.NewReader(fullMessage[pointerVal:])
			pointedName, err := parseDomainName(pointerReader, fullMessage)
			if err != nil {
				return "", fmt.Errorf("following pointer to offset %d: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			break
		}

		labelLength := int(lengthByte)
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

	if len(labels) == 0 {
		return ".", nil
	}

	fullName := strings.Join(labels, ".")
	if len(fullName) > maxDomainNameLength {
		return "", fmt.Errorf("%w: reconstructed name '%s' exceeds max length", errDomainNameTooLong, fullName)
	}
	return fullName, nil
}

// parseQuestions parses the question section of a DNS message.
func parseQuestions(r *bytes.Reader, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, error) {
	questions := make([]DNSQuestion, 0, numQuestions)
	for i := uint16(0); i < numQuestions; i++ {
		domainName, err := parseDomainName(r, fullMessage)
		if err != nil {
			return nil, fmt.Errorf("parsing name for question %d: %w", i+1, err)
		}

		// Read the raw uint16 values from the stream.
		var qType, qClass uint16
		if err := binary.Read(r, binary.BigEndian, &qType); err != nil {
			return nil, fmt.Errorf("%w: reading QTYPE for question %d", io.ErrUnexpectedEOF, i+1)
		}
		if err := binary.Read(r, binary.BigEndian, &qClass); err != nil {
			return nil, fmt.Errorf("%w: reading QCLASS for question %d", io.ErrUnexpectedEOF, i+1)
		}

		// Cast the raw values to our custom types when creating the struct.
		questions = append(questions, DNSQuestion{
			Name:  domainName,
			Type:  DNSRecordType(qType),
			Class: DNSClass(qClass),
		})
	}
	return questions, nil
}

// parseResourceRecords parses a section of resource records.
func parseResourceRecords(r *bytes.Reader, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, error) {
	records := make([]DNSResourceRecord, 0, numRecords)
	for i := uint16(0); i < numRecords; i++ {
		rrName, err := parseDomainName(r, fullMessage)
		if err != nil {
			return nil, fmt.Errorf("parsing name for RR %d: %w", i+1, err)
		}

		// Read the fixed-size fields into temporary raw type variables.
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16

		if err := binary.Read(r, binary.BigEndian, &rrType); err != nil {
			return nil, fmt.Errorf("%w: reading TYPE for RR %d", io.ErrUnexpectedEOF, i+1)
		}
		if err := binary.Read(r, binary.BigEndian, &rrClass); err != nil {
			return nil, fmt.Errorf("%w: reading CLASS for RR %d", io.ErrUnexpectedEOF, i+1)
		}
		if err := binary.Read(r, binary.BigEndian, &rrTTL); err != nil {
			return nil, fmt.Errorf("%w: reading TTL for RR %d", io.ErrUnexpectedEOF, i+1)
		}
		if err := binary.Read(r, binary.BigEndian, &rrRDLength); err != nil {
			return nil, fmt.Errorf("%w: reading RDLENGTH for RR %d", io.ErrUnexpectedEOF, i+1)
		}

		if r.Len() < int(rrRDLength) {
			return nil, fmt.Errorf("%w: for RDATA of RR %d (expected %d, got %d)", io.ErrUnexpectedEOF, i+1, rrRDLength, r.Len())
		}
		rrRData := make([]byte, rrRDLength)
		if _, err := io.ReadFull(r, rrRData); err != nil {
			return nil, fmt.Errorf("reading RDATA for RR %d: %w", i+1, err)
		}

		// Cast the raw values to our custom types when creating the struct.
		records = append(records, DNSResourceRecord{
			Name:     rrName,
			Type:     DNSRecordType(rrType),
			Class:    DNSClass(rrClass),
			TTL:      rrTTL,
			RDLength: rrRDLength,
			RData:    rrRData,
		})
	}
	return records, nil
}
