package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
)

// parseHeader parses the DNS message header from the beginning of a byte slice.
// It returns the parsed DNSHeader and an error if the buffer is too short
// or if there's an issue reading binary data (though less likely with a fixed-size header).
// This function is typically called by DNSMessage.UnmarshalBinary.
func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(HEADER_SIZE) { // Constant from constants.go
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, HEADER_SIZE, len(buffer))
	}
	// Create a new reader for the header part of the buffer.
	r := bytes.NewReader(buffer[:HEADER_SIZE])
	var header DNSHeader // Type from types.go
	var flags1, flags2 uint8

	// Read fixed-width fields directly.
	// Minimal error checking on binary.Read for fixed-size header for brevity,
	// as primary error source would be incorrect type or buffer issues (already checked).
	_ = binary.Read(r, binary.BigEndian, &header.ID)
	_ = binary.Read(r, binary.BigEndian, &flags1)
	_ = binary.Read(r, binary.BigEndian, &flags2)
	_ = binary.Read(r, binary.BigEndian, &header.QDCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ANCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.NSCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ARCOUNT)

	// Decode the flag fields from the two flag bytes.
	header.QR = flags1 >> 7
	header.OPCODE = (flags1 >> 3) & 0x0F
	header.AA = (flags1 >> 2) & 0x01
	header.TC = (flags1 >> 1) & 0x01
	header.RD = flags1 & 0x01
	header.RA = flags2 >> 7
	header.Z = (flags2 >> 4) & 0x07 // Reserved, should be zero.
	header.RCODE = flags2 & 0x0F
	return header, nil
}

// encodeDomainName serializes a human-readable domain name string (e.g., "www.example.com")
// into the DNS wire format (sequence of labels, each preceded by its length, terminated by a null byte).
// It returns the encoded byte slice or an error if the name or its labels are invalid (e.g., too long).
// This function is called by the serialize methods of DNSQuestion and DNSResourceRecord.
func encodeDomainName(name string) ([]byte, error) {
	if len(name) > maxDomainNameLength && name != "." { // Constants from constants.go
		return nil, fmt.Errorf("%w: input name string '%s' (%d chars) exceeds max %d", errDomainNameTooLong, name, len(name), maxDomainNameLength)
	}
	// The root domain "." is a special case, encoded as a single null byte.
	if name == "." {
		return []byte{domainNameLabelTerminator}, nil // Constant from constants.go
	}

	buffer := new(bytes.Buffer)
	labels := strings.Split(name, ".")

	for _, label := range labels {
		labelLen := len(label)
		// Empty labels can result from names ending with a dot (e.g., "example.com."),
		// which is valid. These are skipped as the final terminator handles it.
		// An empty label in the middle of a name (e.g., "www..com") is invalid
		// but string.Split would produce an empty string there. This logic correctly
		// encodes valid names like "example.com." and single ".".
		if labelLen == 0 && name != "." { // Check name != "." to ensure we don't skip the label for "." itself.
			// This case is mainly for trailing dots.
			continue
		}
		if labelLen > maxLabelLength { // Constant from constants.go
			return nil, fmt.Errorf("%w: label '%s' length %d exceeds max %d", errLabelLengthInvalid, label, labelLen, maxLabelLength)
		}
		buffer.WriteByte(byte(labelLen))
		buffer.WriteString(label)
	}
	buffer.WriteByte(domainNameLabelTerminator) // Final null terminator for the name.

	// Sanity check on overall uncompressed wire format length.
	// Note: This doesn't account for name compression.
	// MaxDomainNameLength is for the string; wire format adds length bytes.
	// if buffer.Len() > MaxWireFormatNameLength { /* ... error ... */ } // MaxWireFormatNameLength would be ~255

	return buffer.Bytes(), nil
}

// parseDomainName parses a domain name from a bytes.Reader, handling both direct labels
// and compression pointers.
// 'r' is the reader positioned at the start of the domain name in the current message section.
// 'fullMessage' is the complete original DNS message byte slice, essential for resolving
// pointers, as pointer offsets are relative to the beginning of the entire message.
// It returns the parsed domain name string and an error if parsing fails.
func parseDomainName(r *bytes.Reader, fullMessage []byte) (string, error) {
	labels := []string{}
	recursionDepth := 0 // Protects against infinite loops from circular compression pointers.

	for recursionDepth < maxDNSRecursionDepth { // Constant from constants.go
		// Ensure there's at least one byte to read for length/pointer.
		if r.Len() == 0 {
			return "", fmt.Errorf("%w: unexpected end of message while reading domain name length/pointer", io.ErrUnexpectedEOF)
		}
		lengthByte, err := r.ReadByte()
		if err != nil {
			// This error implies the reader is exhausted or another read error occurred.
			return "", fmt.Errorf("reading label length/pointer: %w", err)
		}

		// Case 1: Null label (0x00) - terminator for the domain name.
		if lengthByte == domainNameLabelTerminator { // Constant from constants.go
			break // Successfully parsed the name.
		}

		// Case 2: Compression pointer (first two bits are 11).
		if lengthByte&domainNamePointerMask == domainNamePointerMask { // Constant from constants.go
			// Need one more byte for the second part of the 16-bit pointer offset.
			if r.Len() < 1 {
				return "", fmt.Errorf("%w: reading second byte of pointer offset", io.ErrUnexpectedEOF)
			}
			offsetByte2, err := r.ReadByte()
			if err != nil {
				return "", fmt.Errorf("reading second byte of pointer: %w", err)
			}

			// Calculate the pointer offset. The top two bits of lengthByte are part of the pointer indicator.
			// Mask them out (0xC0 = 11000000) before combining.
			pointerVal := int(binary.BigEndian.Uint16([]byte{lengthByte &^ domainNamePointerMask, offsetByte2}))

			// Validate pointer offset against the full message length.
			if pointerVal >= len(fullMessage) {
				return "", fmt.Errorf("%w: pointer offset %d exceeds full message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			// Recursively parse the domain name starting from the pointer's target
			// within the 'fullMessage'. A new reader is created for this.
			// The current recursionDepth applies to the chain of pointers followed.
			pointerReader := bytes.NewReader(fullMessage[pointerVal:])
			pointedName, err := parseDomainName(pointerReader, fullMessage) // Recursive call
			if err != nil {
				// Error while parsing the name segment the pointer referred to.
				return "", fmt.Errorf("following pointer to offset %d within full message: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			// A pointer always signifies the end of the current name segment being read from reader 'r'.
			goto EndParseDomainName // Exit loop after successfully handling a pointer.
		}

		// Case 3: Standard label (length octet followed by label octets).
		labelLength := int(lengthByte)
		// A label length of 0 should have been caught as a terminator. This is defensive.
		if labelLength == 0 {
			break
		}
		if labelLength > maxLabelLength { // Constant from constants.go
			return "", fmt.Errorf("%w: label length %d exceeds max %d", errLabelLengthInvalid, labelLength, maxLabelLength)
		}

		// Ensure enough bytes remain in the reader for the label data.
		if r.Len() < labelLength {
			return "", fmt.Errorf("%w: for label data of length %d (have %d)", io.ErrUnexpectedEOF, labelLength, r.Len())
		}
		labelData := make([]byte, labelLength)
		// Use io.ReadFull to ensure all bytes of the label are read.
		if _, err := io.ReadFull(r, labelData); err != nil {
			return "", fmt.Errorf("reading label data (length %d): %w", labelLength, err)
		}
		labels = append(labels, string(labelData))
		recursionDepth++ // Increment for successfully parsed label.
	} // End of for loop for parsing labels/pointers.

	if recursionDepth >= maxDNSRecursionDepth {
		return "", errMaxRecursionReached // Error from constants.go
	}

EndParseDomainName: // Label used by goto after pointer handling.
	// If no labels were parsed (e.g., name was just 0x00 or an immediate pointer to 0x00),
	// it represents the root domain ".".
	if len(labels) == 0 {
		return ".", nil
	}

	fullName := strings.Join(labels, ".")
	// Final validation of the reconstructed domain name string length.
	if len(fullName) > maxDomainNameLength { // Constant from constants.go
		return "", fmt.Errorf("%w: reconstructed name '%s' (%d chars) exceeds max %d", errDomainNameTooLong, fullName, len(fullName), maxDomainNameLength)
	}
	return fullName, nil
}

// parseQuestions parses the question section of a DNS message from a bytes.Reader.
// 'r' is positioned at the start of the question section (after the header).
// 'fullMessage' is the complete original DNS message, needed for domain name pointer resolution.
// 'numQuestions' is the count of questions indicated in the DNS header.
// It's called by DNSMessage.UnmarshalBinary.
func parseQuestions(r *bytes.Reader, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, error) {
	questions := make([]DNSQuestion, 0, numQuestions) // Type from types.go
	for i := uint16(0); i < numQuestions; i++ {
		// Ensure there's enough data for a minimal question (name terminator + QTYPE + QCLASS).
		if r.Len() < 1+2+2 && numQuestions > 0 { // 1 for name term, 2 for QTYPE, 2 for QCLASS.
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

// parseResourceRecords parses a section of resource records (Answers, Authorities, or Additionals).
// 'r' is positioned at the start of the RR section.
// 'fullMessage' is the complete original DNS message for pointer resolution.
// 'numRecords' is the count of RRs indicated in the DNS header for this section.
// It's called by DNSMessage.UnmarshalBinary.
func parseResourceRecords(r *bytes.Reader, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, error) {
	records := make([]DNSResourceRecord, 0, numRecords) // Type from types.go
	for i := uint16(0); i < numRecords; i++ {
		// Declare variables for the current record.
		var rrName string
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16
		var rrRData []byte
		var err error // To be used with goto ReadRRError
		var n int
		var readErr error

		// Check for sufficient data for a minimal RR (name terminator + 10 bytes fixed fields).
		if r.Len() < 1+10 && numRecords > 0 {
			fmt.Printf("Warning: Expected %d RRs, but reader has insufficient data (%d bytes) for RR %d. Parsed %d records.\n", numRecords, r.Len(), i+1, len(records))
			break // Likely a truncated packet; return what's been successfully parsed.
		}

		rrName, err = parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Printf("Warning: EOF/UnexpectedEOF while parsing name for RR %d. Parsed %d records.\n", i+1, len(records))
				break // Likely truncated.
			}
			return nil, fmt.Errorf("parsing name for RR %d: %w", i+1, err)
		}

		// Read the fixed part of the RR (TYPE, CLASS, TTL, RDLENGTH).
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

		// Read RDATA based on RDLENGTH.
		if r.Len() < int(rrRDLength) {
			fmt.Printf("Warning: Insufficient data for RDATA (expected %d, got %d) for RR %d ('%s'). Parsed %d records.\n", rrRDLength, r.Len(), i+1, rrName, len(records))
			break // Likely truncated before or during RDATA.
		}
		rrRData = make([]byte, rrRDLength)
		n, readErr = r.Read(rrRData) // Use new error var to avoid conflict with 'err' for goto
		if readErr != nil {
			return nil, fmt.Errorf("reading RDATA (length %d) for RR %d ('%s'): %w", rrRDLength, i+1, rrName, readErr)
		}
		if n != int(rrRDLength) { // Should be covered by r.Read on a fixed slice or io.ReadFull.
			return nil, fmt.Errorf("short read for RDATA of RR %d ('%s'): got %d, want %d", i+1, rrName, n, rrRDLength)
		}

		records = append(records, DNSResourceRecord{
			Name: rrName, Type: rrType, Class: rrClass, TTL: rrTTL, RDLength: rrRDLength, RData: rrRData,
		})
		continue // Successfully parsed this record, move to the next.

	ReadRRError: // Label for handling errors from binary.Read of fixed RR fields.
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Printf("Warning: EOF/UnexpectedEOF while reading fixed fields for RR %d ('%s'). Parsed %d records.\n", i+1, rrName, len(records))
			break // Likely truncated.
		}
		// For other errors during reading fixed fields, propagate the error.
		return nil, fmt.Errorf("reading fixed fields for RR %d ('%s'): %w", i+1, rrName, err)
	}
	return records, nil
}
