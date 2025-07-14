package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log"
)

// serializeResourceRecords is a helper to serialize a slice of RRs into a buffer.
func serializeResourceRecords(buffer *bytes.Buffer, records []DNSResourceRecord, sectionName string) error {
	for i, rr := range records {
		rrBytes, err := rr.serialize()
		if err != nil {
			// Return a more specific error message.
			return fmt.Errorf("serializing %s record %d (%s): %w", sectionName, i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}
	return nil
}

// --- Serialize methods for individual DNS components ---

// serialize converts the DNSHeader struct into its DNS wire format byte representation.
func (header *DNSHeader) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Combine individual flag bits back into the two flag octets.
	// The RCODE field must be cast back to its underlying uint8 type for bitwise operations.
	flags1 := header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	flags2 := header.RA<<7 | header.Z<<4 | uint8(header.RCODE)

	fieldsToSerialize := []interface{}{
		header.ID, flags1, flags2, header.QDCOUNT, header.ANCOUNT, header.NSCOUNT, header.ARCOUNT,
	}
	for _, field := range fieldsToSerialize {
		if err := binary.Write(buffer, binary.BigEndian, field); err != nil {
			return nil, fmt.Errorf("binary.Write failed during header field serialization: %w", err)
		}
	}

	if buffer.Len() != int(headerSize) {
		return nil, fmt.Errorf("internal error: header serialization produced %d bytes, expected %d", buffer.Len(), headerSize)
	}
	return buffer.Bytes(), nil
}

// serialize converts the DNSQuestion struct into its DNS wire format byte representation.
func (question *DNSQuestion) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(question.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding question name '%s': %w", question.Name, err)
	}
	buffer.Write(encodedName)

	// Cast the custom types back to uint16 for binary writing.
	if err := binary.Write(buffer, binary.BigEndian, uint16(question.Type)); err != nil {
		return nil, fmt.Errorf("writing question type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, uint16(question.Class)); err != nil {
		return nil, fmt.Errorf("writing question class: %w", err)
	}

	return buffer.Bytes(), nil
}

// serialize converts the DNSResourceRecord struct into its DNS wire format byte representation.
func (rr *DNSResourceRecord) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(rr.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding RR name '%s': %w", rr.Name, err)
	}
	buffer.Write(encodedName)

	// Cast the custom types back to uint16 for binary writing.
	if err := binary.Write(buffer, binary.BigEndian, uint16(rr.Type)); err != nil {
		return nil, fmt.Errorf("writing RR type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, uint16(rr.Class)); err != nil {
		return nil, fmt.Errorf("writing RR class: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, rr.TTL); err != nil {
		return nil, fmt.Errorf("writing RR TTL: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, uint16(len(rr.RData))); err != nil {
		return nil, fmt.Errorf("writing RR RDLength: %w", err)
	}

	if _, err := buffer.Write(rr.RData); err != nil {
		return nil, fmt.Errorf("writing RR RData: %w", err)
	}

	return buffer.Bytes(), nil
}

// --- MarshalBinary and UnmarshalBinary for DNSMessage ---

// UnmarshalBinary parses the raw byte slice 'data' into the fields of the DNSMessage struct 'm'.
// This method relies on helper functions from parser.go to parse individual sections.
func (m *DNSMessage) UnmarshalBinary(data []byte) error {
	var err error

	m.Header, err = parseHeader(data)
	if err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}

	if m.Header.TC == 1 {
		log.Println("Warning: Received truncated message (TC flag set in header)")
	}

	reader := bytes.NewReader(data[headerSize:])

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
		return fmt.Errorf("%w: %d unconsumed bytes at end of message", errMalformedPacket, reader.Len())
	}

	return nil
}

// MarshalBinary serializes the DNSMessage struct 'm' into its DNS wire format byte representation.
func (m *DNSMessage) MarshalBinary() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Update the header counts before serializing.
	m.Header.QDCOUNT = uint16(len(m.Questions))
	m.Header.ANCOUNT = uint16(len(m.Answers))
	m.Header.NSCOUNT = uint16(len(m.Authorities))
	m.Header.ARCOUNT = uint16(len(m.Additionals))

	headerBytes, err := m.Header.serialize()
	if err != nil {
		return nil, fmt.Errorf("serializing header: %w", err)
	}
	buffer.Write(headerBytes)

	for i, q := range m.Questions {
		qBytes, err := q.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing question %d (%s): %w", i+1, q.Name, err)
		}
		buffer.Write(qBytes)
	}

	if err := serializeResourceRecords(buffer, m.Answers, "answer"); err != nil {
		return nil, err
	}
	if err := serializeResourceRecords(buffer, m.Authorities, "authority"); err != nil {
		return nil, err
	}
	if err := serializeResourceRecords(buffer, m.Additionals, "additional"); err != nil {
		return nil, err
	}

	return buffer.Bytes(), nil
}
