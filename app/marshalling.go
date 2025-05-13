package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	// "io" // Not directly needed here for these functions
)

// --- Serialize methods for individual DNS components ---

// serialize converts the DNSHeader struct into its DNS wire format byte representation.
// This method is primarily a helper for DNSMessage.MarshalBinary.
// It returns a byte slice representing the serialized header and an error if serialization fails.
func (header *DNSHeader) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer) // Use bytes.Buffer for efficient byte concatenation.

	// Combine individual flag bits back into the two flag octets.
	flags1 := header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	flags2 := header.RA<<7 | header.Z<<4 | header.RCODE

	// Write all header fields in network byte order (BigEndian).
	// Using a loop for brevity, but could write each field individually with binary.Write.
	fieldsToSerialize := []interface{}{
		header.ID, flags1, flags2, header.QDCOUNT, header.ANCOUNT, header.NSCOUNT, header.ARCOUNT,
	}
	for _, field := range fieldsToSerialize {
		if err := binary.Write(buffer, binary.BigEndian, field); err != nil {
			// This error is unlikely with correct types and a bytes.Buffer but included for robustness.
			return nil, fmt.Errorf("binary.Write failed during header field serialization: %w", err)
		}
	}

	// Sanity check for correct header size.
	if buffer.Len() != int(HEADER_SIZE) { // Constant from constants.go
		return nil, fmt.Errorf("internal error: header serialization produced %d bytes, expected %d", buffer.Len(), HEADER_SIZE)
	}
	return buffer.Bytes(), nil
}

// serialize converts the DNSQuestion struct into its DNS wire format byte representation.
// This method is primarily a helper for DNSMessage.MarshalBinary.
// It calls encodeDomainName (from parser.go) for the question name.
// Returns a byte slice and an error if serialization fails.
func (question *DNSQuestion) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Encode the domain name into wire format.
	encodedName, err := encodeDomainName(question.Name) // Function from parser.go
	if err != nil {
		return nil, fmt.Errorf("encoding question name '%s': %w", question.Name, err)
	}
	buffer.Write(encodedName)

	// Write QTYPE and QCLASS fields in network byte order.
	if err := binary.Write(buffer, binary.BigEndian, question.Type); err != nil {
		return nil, fmt.Errorf("writing question type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, question.Class); err != nil {
		return nil, fmt.Errorf("writing question class: %w", err)
	}

	return buffer.Bytes(), nil
}

// serialize converts the DNSResourceRecord struct into its DNS wire format byte representation.
// This method is primarily a helper for DNSMessage.MarshalBinary.
// It calls encodeDomainName (from parser.go) for the record name and calculates RDLength from RData.
// Returns a byte slice and an error if serialization fails.
func (rr *DNSResourceRecord) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Encode the domain name.
	encodedName, err := encodeDomainName(rr.Name) // Function from parser.go
	if err != nil {
		return nil, fmt.Errorf("encoding RR name '%s': %w", rr.Name, err)
	}
	buffer.Write(encodedName)

	// Write TYPE, CLASS, TTL, and RDLENGTH.
	// RDLENGTH is determined by the actual length of the RDATA.
	if err := binary.Write(buffer, binary.BigEndian, rr.Type); err != nil {
		return nil, fmt.Errorf("writing RR type: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, rr.Class); err != nil {
		return nil, fmt.Errorf("writing RR class: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, rr.TTL); err != nil {
		return nil, fmt.Errorf("writing RR TTL: %w", err)
	}
	if err := binary.Write(buffer, binary.BigEndian, uint16(len(rr.RData))); err != nil {
		return nil, fmt.Errorf("writing RR RDLength: %w", err)
	}

	// Write the RDATA itself.
	if _, err := buffer.Write(rr.RData); err != nil {
		// This error is unlikely with bytes.Buffer unless rr.RData is nil and Write attempts to dereference,
		// but bytes.Buffer.Write handles nil slices by writing nothing.
		return nil, fmt.Errorf("writing RR RData: %w", err)
	}

	return buffer.Bytes(), nil
}

// --- MarshalBinary and UnmarshalBinary for DNSMessage ---

// UnmarshalBinary parses the raw byte slice 'data' representing a DNS message
// into the fields of the DNSMessage struct 'm'.
// It implements the encoding.BinaryUnmarshaler interface.
// This method relies on helper functions from parser.go to parse individual sections.
func (m *DNSMessage) UnmarshalBinary(data []byte) error {
	var err error // Declare error variable to be used throughout.

	// Step 1: Parse the header.
	// parseHeader is defined in parser.go.
	m.Header, err = parseHeader(data)
	if err != nil {
		// If header parsing fails, the rest of the message cannot be reliably parsed.
		return fmt.Errorf("parsing header: %w", err)
	}

	// Log if the Truncation (TC) bit is set in the header.
	// The caller might decide to retry with TCP if TC is set.
	if m.Header.TC == 1 {
		fmt.Println("Warning: Received truncated message (TC flag set in header)")
	}

	// Create a bytes.Reader for the remainder of the message (after the header).
	// The full 'data' slice is passed as 'fullMessage' to parser helpers for pointer resolution.
	reader := bytes.NewReader(data[HEADER_SIZE:]) // Constant from constants.go

	// Step 2: Parse the Question section.
	// parseQuestions is defined in parser.go.
	m.Questions, err = parseQuestions(reader, data, m.Header.QDCOUNT)
	if err != nil {
		return fmt.Errorf("parsing questions: %w", err)
	}

	// Step 3: Parse the Answer section.
	// parseResourceRecords is defined in parser.go.
	m.Answers, err = parseResourceRecords(reader, data, m.Header.ANCOUNT)
	if err != nil {
		return fmt.Errorf("parsing answers: %w", err)
	}

	// Step 4: Parse the Authority section.
	m.Authorities, err = parseResourceRecords(reader, data, m.Header.NSCOUNT)
	if err != nil {
		return fmt.Errorf("parsing authorities: %w", err)
	}

	// Step 5: Parse the Additional section.
	m.Additionals, err = parseResourceRecords(reader, data, m.Header.ARCOUNT)
	if err != nil {
		return fmt.Errorf("parsing additionals: %w", err)
	}

	// Step 6: Check for any unconsumed bytes at the end of the message.
	// This could indicate a malformed packet or extra data not accounted for by header counts.
	if reader.Len() > 0 {
		return fmt.Errorf("%w: %d unconsumed bytes at end of message", errMalformedPacket, reader.Len()) // errMalformedPacket from constants.go
	}

	return nil // Successfully unmarshaled the message.
}

// MarshalBinary serializes the DNSMessage struct 'm' into its DNS wire format byte representation.
// It implements the encoding.BinaryMarshaler interface.
// This method updates the counts in the header before serializing and then serializes
// each section of the message.
func (m *DNSMessage) MarshalBinary() ([]byte, error) {
	buffer := new(bytes.Buffer)

	// Crucially, update the counts in the header to reflect the actual number of items
	// in each section of the DNSMessage struct before serializing the header.
	m.Header.QDCOUNT = uint16(len(m.Questions))
	m.Header.ANCOUNT = uint16(len(m.Answers))
	m.Header.NSCOUNT = uint16(len(m.Authorities))
	m.Header.ARCOUNT = uint16(len(m.Additionals))

	// Step 1: Serialize the header.
	headerBytes, err := m.Header.serialize() // Calls serialize method from this file
	if err != nil {
		return nil, fmt.Errorf("serializing header: %w", err)
	}
	buffer.Write(headerBytes)

	// Step 2: Serialize the Question section.
	for i, q := range m.Questions {
		qBytes, err := q.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing question %d (%s): %w", i+1, q.Name, err)
		}
		buffer.Write(qBytes)
	}

	// Step 3: Serialize the Answer section.
	for i, rr := range m.Answers {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing answer %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	// Step 4: Serialize the Authority section.
	for i, rr := range m.Authorities {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing authority %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	// Step 5: Serialize the Additional section.
	for i, rr := range m.Additionals {
		rrBytes, err := rr.serialize() // Calls serialize method from this file
		if err != nil {
			return nil, fmt.Errorf("serializing additional %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}

	// Note: DNS message compression for domain names is not implemented in this serialization.
	// For efficiency in larger messages, compression would be a significant improvement.

	return buffer.Bytes(), nil
}
