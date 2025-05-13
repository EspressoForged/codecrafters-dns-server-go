package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	// "io" // Not directly needed here, but parser.go uses it
)

// --- Serialize methods for individual DNS components ---

// serialize converts the DNSHeader to its byte representation.
// It's a helper for DNSMessage.MarshalBinary.
func (header *DNSHeader) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	flags1 := header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	flags2 := header.RA<<7 | header.Z<<4 | header.RCODE

	// Write fields using binary.Write
	// Error checking for binary.Write is minimal here for brevity,
	// as it should succeed with correct types and a growing buffer.
	_ = binary.Write(buffer, binary.BigEndian, header.ID)
	_ = binary.Write(buffer, binary.BigEndian, flags1)
	_ = binary.Write(buffer, binary.BigEndian, flags2)
	_ = binary.Write(buffer, binary.BigEndian, header.QDCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.ANCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.NSCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.ARCOUNT)

	if buffer.Len() != int(HEADER_SIZE) { // Constant from constants.go
		return nil, fmt.Errorf("internal error: header serialization produced %d bytes, expected %d", buffer.Len(), HEADER_SIZE)
	}
	return buffer.Bytes(), nil
}

// serialize converts the DNSQuestion to its byte representation.
// It's a helper for DNSMessage.MarshalBinary.
func (question *DNSQuestion) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(question.Name) // Function from parser.go
	if err != nil {
		return nil, fmt.Errorf("encoding question name '%s': %w", question.Name, err)
	}
	buffer.Write(encodedName)

	// Write Type and Class
	if err := binary.Write(buffer, binary.BigEndian, question.Type); err != nil {
		return nil, fmt.Errorf("writing question type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, question.Class); err != nil {
		return nil, fmt.Errorf("writing question class: %w", err)
	}

	return buffer.Bytes(), nil
}

// serialize converts the DNSResourceRecord to its byte representation.
// It's a helper for DNSMessage.MarshalBinary.
func (rr *DNSResourceRecord) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(rr.Name) // Function from parser.go
	if err != nil {
		return nil, fmt.Errorf("encoding RR name '%s': %w", rr.Name, err)
	}
	buffer.Write(encodedName)

	// Write Type, Class, TTL, and RDLength
	if err := binary.Write(buffer, binary.BigEndian, rr.Type); err != nil {
		return nil, fmt.Errorf("writing RR type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, rr.Class); err != nil {
		return nil, fmt.Errorf("writing RR class: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, rr.TTL); err != nil {
		return nil, fmt.Errorf("writing RR TTL: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, uint16(len(rr.RData))); err != nil { // RDLength is len(RData)
		return nil, fmt.Errorf("writing RR RDLength: %w", err)
	}

	// Write RData
	if _, err := buffer.Write(rr.RData); err != nil {
		return nil, fmt.Errorf("writing RR RData: %w", err)
	}

	return buffer.Bytes(), nil
}

// --- MarshalBinary and UnmarshalBinary for DNSMessage ---

// UnmarshalBinary parses the byte slice data into the DNSMessage fields.
// It implements the encoding.BinaryUnmarshaler interface.
func (m *DNSMessage) UnmarshalBinary(data []byte) error {
	var err error
	// parseHeader is defined in parser.go
	m.Header, err = parseHeader(data)
	if err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}

	if m.Header.TC == 1 {
		fmt.Println("Warning: Received truncated message (TC flag set in header)")
	}

	// Create a reader for the message body (after the header)
	reader := bytes.NewReader(data[HEADER_SIZE:]) // Constant from constants.go

	// parseQuestions and parseResourceRecords are defined in parser.go
	m.Questions, err = parseQuestions(reader, data, m.Header.QDCOUNT)
	if err != nil {
		return fmt.Errorf("parsing questions: %w", err)
	}

	m.Answers, err = parseResourceRecords(reader, data, m.Header.ANCOUNT)
	if err != nil {
		return fmt.Errorf("parsing answers: %w", err)
	}

	m.Authorities, err = parseResourceRecords(reader, data, m.Header.NSCOUNT)
	if err != nil {
		return fmt.Errorf("parsing authorities: %w", err)
	}

	m.Additionals, err = parseResourceRecords(reader, data, m.Header.ARCOUNT)
	if err != nil {
		return fmt.Errorf("parsing additionals: %w", err)
	}

	if reader.Len() > 0 {
		fmt.Printf("Warning: %d unconsumed bytes in DNS message after parsing all sections\n", reader.Len())
	}

	return nil
}

// MarshalBinary serializes the DNSMessage into a byte slice.
// It implements the encoding.BinaryMarshaler interface.
func (m *DNSMessage) MarshalBinary() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Ensure counts in the header are correct based on the current message content
	m.Header.QDCOUNT = uint16(len(m.Questions))
	m.Header.ANCOUNT = uint16(len(m.Answers))
	m.Header.NSCOUNT = uint16(len(m.Authorities))
	m.Header.ARCOUNT = uint16(len(m.Additionals))

	headerBytes, err := m.Header.serialize() // Calls serialize method from this file
	if err != nil {
		return nil, fmt.Errorf("serializing header: %w", err)
	}
	buffer.Write(headerBytes)

	for i, q := range m.Questions {
		qBytes, err := q.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing question %d (%s): %w", i+1, q.Name, err)
		}
		buffer.Write(qBytes)
	}

	for i, rr := range m.Answers {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing answer %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	for i, rr := range m.Authorities {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing authority %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	for i, rr := range m.Additionals {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing additional %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	return buffer.Bytes(), nil
}
