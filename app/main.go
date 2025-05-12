package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Constants for DNS message structure and values
const (
	HEADER_SIZE               uint16 = 12
	UDP_ADDRESS               string = "127.0.0.1:2053"
	defaultBufferSize         int    = 512
	dnsTypeA                  uint16 = 1
	dnsClassIN                uint16 = 1
	RCodeNoError              uint8  = 0
	RCodeFormErr              uint8  = 1
	RCodeServFail             uint8  = 2
	RCodeNotImplemented       uint8  = 4
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxLabelLength            int    = 63
	maxDomainNameLength       int    = 255
	maxDNSRecursionDepth      int    = 10
	defaultTimeout                   = 2 * time.Second
)

// Variable for hardcoded data (cannot be const)
var hardcodedRData = []byte{8, 8, 8, 8}

// Custom error types & standard errors
var (
	errBufferTooShort = errors.New("buffer too short")
	// errMalformedPacket     = errors.New("malformed packet")
	errPointerOutOfBounds  = errors.New("pointer out of bounds")
	errLabelLengthInvalid  = errors.New("invalid label length")
	errDomainNameTooLong   = errors.New("domain name exceeds max length")
	errMaxRecursionReached = errors.New("max recursion depth reached")
	// Use io.EOF and io.ErrUnexpectedEOF where appropriate from reader/binary.Read
)

type DNSHeader struct {
	ID      uint16
	QR      uint8
	OPCODE  uint8
	AA      uint8
	TC      uint8
	RD      uint8
	RA      uint8
	Z       uint8
	RCODE   uint8
	QDCOUNT uint16
	ANCOUNT uint16
	NSCOUNT uint16
	ARCOUNT uint16
}

// parseHeader reads header data using binary.Read from a reader created from the buffer.
func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(HEADER_SIZE) {
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, HEADER_SIZE, len(buffer))
	}
	// Create a reader specifically for the header part
	r := bytes.NewReader(buffer[:HEADER_SIZE])
	var header DNSHeader
	var flags1, flags2 uint8 // To read the two bytes containing flags

	err := binary.Read(r, binary.BigEndian, &header.ID)
	if err != nil { // Should not happen with fixed size reader, but check anyway
		return DNSHeader{}, fmt.Errorf("reading header ID: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &flags1)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header flags byte 1: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &flags2)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header flags byte 2: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &header.QDCOUNT)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header QDCOUNT: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &header.ANCOUNT)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header ANCOUNT: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &header.NSCOUNT)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header NSCOUNT: %w", err)
	}
	err = binary.Read(r, binary.BigEndian, &header.ARCOUNT)
	if err != nil {
		return DNSHeader{}, fmt.Errorf("reading header ARCOUNT: %w", err)
	}

	// Extract flags from the read bytes
	header.QR = flags1 >> 7
	header.OPCODE = (flags1 >> 3) & 0x0F
	header.AA = (flags1 >> 2) & 0x01
	header.TC = (flags1 >> 1) & 0x01
	header.RD = flags1 & 0x01
	header.RA = flags2 >> 7
	header.Z = (flags2 >> 4) & 0x07 // Reserved, should be 0
	header.RCODE = flags2 & 0x0F

	return header, nil
}

// serialize now returns an error (though unlikely to fail here).
func (header DNSHeader) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer) // Use bytes.Buffer for easier writing

	// Combine flags back into bytes
	flags1 := header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	flags2 := header.RA<<7 | header.Z<<4 | header.RCODE

	// Write fields using binary.Write
	_ = binary.Write(buffer, binary.BigEndian, header.ID)
	_ = binary.Write(buffer, binary.BigEndian, flags1)
	_ = binary.Write(buffer, binary.BigEndian, flags2)
	_ = binary.Write(buffer, binary.BigEndian, header.QDCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.ANCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.NSCOUNT)
	_ = binary.Write(buffer, binary.BigEndian, header.ARCOUNT)
	// binary.Write error checking omitted for brevity as it mainly fails on bad types/buffer issues

	if buffer.Len() != int(HEADER_SIZE) {
		// This should not happen if logic is correct
		return nil, fmt.Errorf("internal error: header serialization produced %d bytes, expected %d", buffer.Len(), HEADER_SIZE)
	}

	return buffer.Bytes(), nil
}

type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

// encodeDomainName serializes a domain name in label format.
func encodeDomainName(name string) ([]byte, error) {
	if len(name) > maxDomainNameLength {
		return nil, fmt.Errorf("%w: '%s' (%d chars)", errDomainNameTooLong, name, len(name))
	}
	if name == "." { // Handle root domain special case
		return []byte{domainNameLabelTerminator}, nil
	}

	buffer := new(bytes.Buffer)
	labels := strings.Split(name, ".")
	for _, label := range labels {
		labelLen := len(label)
		if labelLen == 0 {
			// Skip empty labels often caused by trailing dot (e.g., "example.com.")
			// Correctly handled by Split, results in empty string at end.
			continue
		}
		if labelLen > maxLabelLength {
			return nil, fmt.Errorf("%w: label '%s' length %d exceeds %d", errLabelLengthInvalid, label, labelLen, maxLabelLength)
		}
		buffer.WriteByte(byte(labelLen))
		buffer.WriteString(label)
	}
	buffer.WriteByte(domainNameLabelTerminator) // Add final null terminator

	// Check overall length again in wire format (approximate)
	if buffer.Len() > maxDomainNameLength {
		// Note: RFC doesn't strictly limit wire format length like this, but implementation often does.
		return nil, fmt.Errorf("%w: wire format for '%s' exceeds %d bytes", errDomainNameTooLong, name, maxDomainNameLength)
	}

	return buffer.Bytes(), nil
}

// serialize now returns an error from encodeDomainName.
func (question DNSQuestion) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(question.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding question name '%s': %w", question.Name, err)
	}
	buffer.Write(encodedName)

	_ = binary.Write(buffer, binary.BigEndian, question.Type)
	_ = binary.Write(buffer, binary.BigEndian, question.Class)

	return buffer.Bytes(), nil
}

type DNSResourceRecord struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16 // Usually derived from RData length, but part of wire format
	RData    []byte
}

// serialize now returns an error from encodeDomainName.
func (rr DNSResourceRecord) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)

	encodedName, err := encodeDomainName(rr.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding RR name '%s': %w", rr.Name, err)
	}
	buffer.Write(encodedName)

	_ = binary.Write(buffer, binary.BigEndian, rr.Type)
	_ = binary.Write(buffer, binary.BigEndian, rr.Class)
	_ = binary.Write(buffer, binary.BigEndian, rr.TTL)
	_ = binary.Write(buffer, binary.BigEndian, uint16(len(rr.RData))) // Calculate and write RDLength
	buffer.Write(rr.RData)

	return buffer.Bytes(), nil
}

type DNSResponse struct {
	Header          DNSHeader
	Questions       []DNSQuestion
	ResourceRecords []DNSResourceRecord
	// TODO: Add NS, AR records
}

// parseResponse uses a reader for parsing sections after the header.
func parseResponse(response []byte) (DNSResponse, error) {
	header, err := parseHeader(response)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("parsing header: %w", err)
	}
	if header.TC == 1 {
		fmt.Println("Warning: Received truncated response (TC flag set)")
	}

	// Create reader for the part *after* the header
	reader := bytes.NewReader(response[HEADER_SIZE:])

	questions, err := parseQuestions(reader, response, header.QDCOUNT)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("parsing questions: %w", err)
	}

	resourceRecords, err := parseResourceRecords(reader, response, header.ANCOUNT)
	if err != nil {
		// Allow partial results if ANCOUNT > 0 but parsing failed midway (e.g., truncation)?
		// For now, fail the whole parsing on RR error.
		return DNSResponse{}, fmt.Errorf("parsing resource records: %w", err)
	}

	// TODO: Parse NSCOUNT records
	// nsRecords, err := parseResourceRecords(reader, response, header.NSCOUNT) ...
	// TODO: Parse ARCOUNT records
	// arRecords, err := parseResourceRecords(reader, response, header.ARCOUNT) ...

	// Check for leftover bytes? Could indicate malformed packet or unparsed sections.
	// if reader.Len() > 0 {
	//  fmt.Printf("Warning: %d unconsumed bytes remaining after parsing response\n", reader.Len())
	// }

	parsedResponse := DNSResponse{
		Header:          header,
		Questions:       questions,
		ResourceRecords: resourceRecords,
	}
	return parsedResponse, nil
}

// parseResourceRecords uses a reader.
func parseResourceRecords(r *bytes.Reader, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, error) {
	records := make([]DNSResourceRecord, 0, numRecords)
	for i := uint16(0); i < numRecords; i++ {
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16
		var rrRData []byte
		var n int

		// Check if reader has data before attempting to read RR i
		if r.Len() == 0 && numRecords > 0 {
			// Expected more records but reader is empty. Likely truncated.
			fmt.Printf("Warning: Expected %d RRs, but buffer ended after %d\n", numRecords, i)
			break
		}

		name, err := parseDomainName(r, fullMessage)
		if err != nil {
			// Handle EOF specifically - could mean truncation
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Printf("Warning: EOF while parsing name for RR %d\n", i+1)
				break // Stop parsing RRs, return what we have
			}
			return nil, fmt.Errorf("parsing RR name %d: %w", i+1, err)
		}

		// Read fixed part using binary.Read
		err = binary.Read(r, binary.BigEndian, &rrType)
		if err != nil {
			goto ReadErr
		}
		err = binary.Read(r, binary.BigEndian, &rrClass)
		if err != nil {
			goto ReadErr
		}
		err = binary.Read(r, binary.BigEndian, &rrTTL)
		if err != nil {
			goto ReadErr
		}
		err = binary.Read(r, binary.BigEndian, &rrRDLength)
		if err != nil {
			goto ReadErr
		}

		// Read RData
		if r.Len() < int(rrRDLength) {
			// Not enough bytes left for RDATA - truncated.
			fmt.Printf("Warning: Buffer too short for RDATA (%d bytes) of RR %d\n", rrRDLength, i+1)
			break // Stop parsing RRs, return what we have
		}
		rrRData = make([]byte, rrRDLength)
		n, err = r.Read(rrRData)
		if err != nil {
			// Should not happen if r.Len() check passed, but handle defensively.
			return nil, fmt.Errorf("reading RDATA for RR %d: %w", i+1, err)
		}
		if n != int(rrRDLength) {
			// Should not happen.
			return nil, fmt.Errorf("short read for RDATA of RR %d: got %d, want %d", i+1, n, rrRDLength)
		}

		records = append(records, DNSResourceRecord{
			Name:     name,
			Type:     rrType,
			Class:    rrClass,
			TTL:      rrTTL,
			RDLength: rrRDLength, // Store the length read from packet
			RData:    rrRData,
		})
		continue // Go to next record iteration

	ReadErr: // Label to handle errors from binary.Read sequence
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Printf("Warning: EOF while reading fixed fields for RR %d\n", i+1)
			break // Stop parsing RRs, return what we have
		}
		return nil, fmt.Errorf("reading fixed fields for RR %d: %w", i+1, err)

	} // End for loop

	return records, nil
}

// serialize now returns an error.
func (message DNSResponse) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)
	headerBytes, err := message.Header.serialize()
	if err != nil {
		return nil, fmt.Errorf("serializing response header: %w", err)
	}
	buffer.Write(headerBytes)

	for i, question := range message.Questions {
		qBytes, err := question.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing question %d: %w", i+1, err)
		}
		buffer.Write(qBytes)
	}
	for i, rr := range message.ResourceRecords {
		rrBytes, err := rr.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing resource record %d: %w", i+1, err)
		}
		buffer.Write(rrBytes)
	}
	// TODO: Serialize NS and AR records
	return buffer.Bytes(), nil
}

type DNSRequest struct {
	Header    DNSHeader
	Questions []DNSQuestion
}

// parseRequest uses a reader for parsing sections after the header.
func parseRequest(requestBytes []byte) (DNSRequest, error) {
	header, err := parseHeader(requestBytes)
	if err != nil {
		return DNSRequest{}, fmt.Errorf("parsing header: %w", err)
	}

	// Create reader for the part *after* the header
	reader := bytes.NewReader(requestBytes[HEADER_SIZE:])

	questions, err := parseQuestions(reader, requestBytes, header.QDCOUNT)
	if err != nil {
		return DNSRequest{}, fmt.Errorf("parsing questions: %w", err)
	}

	// Check for leftover bytes? Usually requests only have header+questions.
	// if reader.Len() > 0 {
	//  fmt.Printf("Warning: %d unconsumed bytes remaining after parsing request\n", reader.Len())
	// }

	dnsRequest := DNSRequest{
		Header:    header,
		Questions: questions,
	}
	return dnsRequest, nil
}

// serialize now returns an error.
func (request DNSRequest) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)
	headerBytes, err := request.Header.serialize()
	if err != nil {
		return nil, fmt.Errorf("serializing request header: %w", err)
	}
	buffer.Write(headerBytes)

	for i, question := range request.Questions {
		qBytes, err := question.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing question %d: %w", i+1, err)
		}
		buffer.Write(qBytes)
	}
	return buffer.Bytes(), nil
}

// parseQuestions uses a reader.
func parseQuestions(r *bytes.Reader, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, error) {
	questions := make([]DNSQuestion, 0, numQuestions)
	for i := uint16(0); i < numQuestions; i++ {
		// Check if reader has data before attempting to read question i
		if r.Len() == 0 && numQuestions > 0 {
			return nil, fmt.Errorf("%w: trying to read question %d, but reader is empty", errBufferTooShort, i+1)
		}

		domainName, err := parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading name for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("parsing question name %d: %w", i+1, err)
		}

		var qType, qClass uint16
		err = binary.Read(r, binary.BigEndian, &qType)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QTYPE for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QTYPE for question %d: %w", i+1, err)
		}
		err = binary.Read(r, binary.BigEndian, &qClass)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QCLASS for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QCLASS for question %d: %w", i+1, err)
		}

		question := DNSQuestion{Name: domainName, Type: qType, Class: qClass}
		questions = append(questions, question)
	}
	return questions, nil
}

// parseDomainName uses a reader and handles pointers correctly.
func parseDomainName(r *bytes.Reader, fullMessage []byte) (string, error) {
	labels := []string{}
	recursionDepth := 0 // Protection against pointer loops

	for recursionDepth < maxDNSRecursionDepth {
		lengthByte, err := r.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) { // EOF reading length byte is unexpected unless name is empty/root.
				return "", fmt.Errorf("%w: reading label length/pointer", io.ErrUnexpectedEOF)
			}
			return "", fmt.Errorf("reading label length/pointer: %w", err)
		}

		// Check for termination
		if lengthByte == domainNameLabelTerminator {
			break // End of name found
		}

		// Check for pointer
		if lengthByte&domainNamePointerMask == domainNamePointerMask {
			// Need to read the next byte to form the 16-bit pointer offset
			offsetByte2, err := r.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return "", fmt.Errorf("%w: reading second byte of pointer", io.ErrUnexpectedEOF)
				}
				return "", fmt.Errorf("reading second byte of pointer: %w", err)
			}

			// Combine the two bytes into offset, masking the pointer bits (0xC000)
			pointerVal := int(binary.BigEndian.Uint16([]byte{lengthByte &^ domainNamePointerMask, offsetByte2}))

			if pointerVal >= len(fullMessage) {
				return "", fmt.Errorf("%w: pointer %d exceeds message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			// Recursively parse the name at the pointer location *within the full message*
			// Create a new reader starting at the pointer target
			pointerReader := bytes.NewReader(fullMessage[pointerVal:])
			pointedName, err := parseDomainName(pointerReader, fullMessage) // Recursive call
			if err != nil {
				return "", fmt.Errorf("following pointer to offset %d: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			// A pointer always terminates the current sequence of labels read from *this* reader 'r'.
			goto EndParse // Use goto for clarity to exit after pointer handling
		}

		// Handle normal label
		labelLength := int(lengthByte)
		if labelLength > maxLabelLength {
			return "", fmt.Errorf("%w: label length %d exceeds %d", errLabelLengthInvalid, labelLength, maxLabelLength)
		}

		// Check if reader has enough bytes for the label data
		if r.Len() < labelLength {
			return "", fmt.Errorf("%w: reading %d bytes for label", io.ErrUnexpectedEOF, labelLength)
		}
		labelData := make([]byte, labelLength)
		n, err := r.Read(labelData)
		if err != nil { // Should not happen if r.Len() check passed
			return "", fmt.Errorf("reading label data: %w", err)
		}
		if n != labelLength { // Should not happen
			return "", fmt.Errorf("short read for label data: got %d, want %d", n, labelLength)
		}

		labels = append(labels, string(labelData))
		recursionDepth++ // Only increment recursion depth for labels/pointers followed *in this reader*

	} // End for loop

	if recursionDepth >= maxDNSRecursionDepth {
		return "", errMaxRecursionReached
	}

EndParse:
	fullName := strings.Join(labels, ".")
	// Final check on reconstructed name length
	if len(fullName) > maxDomainNameLength && fullName != "." {
		// Allow "." root domain
		return "", fmt.Errorf("%w: reconstructed name '%s' (%d chars)", errDomainNameTooLong, fullName, len(fullName))
	}
	if len(labels) == 0 {
		return ".", nil // Represent root domain correctly
	}
	return fullName, nil
}

// handleRequest remains largely the same, prepares simple response.
func handleRequest(request DNSRequest) DNSResponse {
	resourceRecords := []DNSResourceRecord{}
	for _, question := range request.Questions {
		if question.Type == dnsTypeA && question.Class == dnsClassIN {
			resourceRecords = append(resourceRecords, handleQuestion(question))
		}
	}

	var rCode uint8
	if request.Header.OPCODE != 0 {
		rCode = RCodeNotImplemented
	} else {
		if request.Header.QDCOUNT > 0 && len(resourceRecords) == 0 {
			rCode = RCodeNoError // Not authoritative, so NoError even if unanswered
		} else {
			rCode = RCodeNoError
		}
	}

	responseHeader := DNSHeader{
		ID: request.Header.ID, QR: 1, OPCODE: request.Header.OPCODE,
		AA: 0, TC: 0, RD: request.Header.RD, RA: 0, Z: 0, RCODE: rCode,
		QDCOUNT: request.Header.QDCOUNT, ANCOUNT: uint16(len(resourceRecords)),
		NSCOUNT: 0, ARCOUNT: 0,
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions,
		ResourceRecords: resourceRecords,
	}
}

// handleForwardRequest uses the reader-based parseResponse.
func handleForwardRequest(request DNSRequest, udpResolverAddr string) (DNSResponse, error) {
	conn, err := net.DialTimeout("udp", udpResolverAddr, defaultTimeout)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("failed to dial upstream resolver %s: %w", udpResolverAddr, err)
	}
	defer conn.Close()

	combinedResourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, defaultBufferSize)
	var firstUpstreamResponse *DNSResponse

	for i, question := range request.Questions {
		forwardReq := DNSRequest{
			Header: request.Header, Questions: []DNSQuestion{question},
		}
		forwardReq.Header.QDCOUNT = 1

		reqBytes, err := forwardReq.serialize() // Now returns error
		if err != nil {
			// Error serializing the request to forward (e.g., bad domain name)
			return DNSResponse{}, fmt.Errorf("failed to serialize forward request for %s: %w", question.Name, err)
		}

		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSResponse{}, fmt.Errorf("failed to set write deadline: %w", err)
		}
		_, err = conn.Write(reqBytes)
		if err != nil {
			return DNSResponse{}, fmt.Errorf("failed to write request for question %s: %w", question.Name, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSResponse{}, fmt.Errorf("failed to set read deadline: %w", err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return DNSResponse{}, fmt.Errorf("timeout reading response for question %s from %s", question.Name, udpResolverAddr)
			}
			return DNSResponse{}, fmt.Errorf("failed to read response for question %s: %w", question.Name, err)
		}

		// Use reader-based parser for upstream response
		resolverResponse, err := parseResponse(responseBuffer[:n])
		if err != nil {
			// Log or metric here?
			fmt.Printf("Warning: Failed to parse upstream response for question %s: %v\n", question.Name, err)
			// Should we return SERVFAIL here, or just ignore this response?
			// Let's ignore and continue, maybe other questions succeed.
			continue // Skip adding records from this failed parse
		}

		if i == 0 {
			firstUpstreamResponse = &resolverResponse
		}
		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)

		// Optional: Check RCODE and break?
		// if resolverResponse.Header.RCODE != RCodeNoError && resolverResponse.Header.RCODE != RCodeNxDomain { break }
	}

	// Construct final response header
	finalRCode := RCodeNoError
	recursionAvailable := uint8(0)

	if firstUpstreamResponse != nil {
		finalRCode = firstUpstreamResponse.Header.RCODE
		recursionAvailable = firstUpstreamResponse.Header.RA
	} else if request.Header.QDCOUNT > 0 {
		// Forwarding attempted but yielded no valid responses at all
		finalRCode = RCodeServFail
	}
	if request.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented
	}

	responseHeader := DNSHeader{
		ID: request.Header.ID, QR: 1, OPCODE: request.Header.OPCODE,
		AA: 0, TC: 0, RD: request.Header.RD, RA: recursionAvailable, Z: 0, RCODE: finalRCode,
		QDCOUNT: request.Header.QDCOUNT, ANCOUNT: uint16(len(combinedResourceRecords)),
		NSCOUNT: 0, ARCOUNT: 0,
	}

	finalResponse := DNSResponse{
		Header: responseHeader, Questions: request.Questions, ResourceRecords: combinedResourceRecords,
	}
	return finalResponse, nil
}

// handleQuestion provides a hardcoded response for A IN questions.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	// This is a simplified local handler
	return DNSResourceRecord{
		Name: question.Name, Type: dnsTypeA, Class: dnsClassIN, TTL: defaultTTL,
		RDLength: uint16(len(hardcodedRData)), RData: hardcodedRData,
	}
}

// buildErrorResponse creates a simple DNS response with an error RCODE.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSResponse {
	// Ensure questions isn't nil if header indicates QDCOUNT > 0
	if questions == nil {
		questions = []DNSQuestion{}
	}
	return DNSResponse{
		Header: DNSHeader{
			ID: requestHeader.ID, QR: 1, OPCODE: requestHeader.OPCODE,
			AA: 0, TC: 0, RD: requestHeader.RD, RA: 0, Z: 0, RCODE: rcode,
			QDCOUNT: uint16(len(questions)), // Use actual length of provided slice
			ANCOUNT: 0, NSCOUNT: 0, ARCOUNT: 0,
		},
		Questions: questions, ResourceRecords: []DNSResourceRecord{},
	}
}

func main() {
	fmt.Println("Logs from your program will appear here!")

	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()

	udpAddr, err := net.ResolveUDPAddr("udp", UDP_ADDRESS)
	if err != nil {
		fmt.Printf("Fatal: Failed to resolve UDP address %s: %v\n", UDP_ADDRESS, err)
		os.Exit(1)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Printf("Fatal: Failed to bind to address %s: %v\n", UDP_ADDRESS, err)
		os.Exit(1)
	}
	defer udpConn.Close()

	fmt.Printf("DNS Server listening on %s\n", UDP_ADDRESS)
	if *resolverAddr != "" {
		fmt.Printf("Forwarding enabled to: %s\n", *resolverAddr)
	}

	buf := make([]byte, defaultBufferSize)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Printf("Error receiving data: %v\n", err)
			continue // Continue listening
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)
		requestData := buf[:size]

		request, err := parseRequest(requestData)
		if err != nil {
			fmt.Printf("Error parsing request from %s: %v\n", source, err)
			// Attempt to build FORMERR response
			respHeader := DNSHeader{}  // Minimal header for error response
			if len(requestData) >= 2 { // Try to get ID for response
				respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
			}
			errorResponse := buildErrorResponse(respHeader, []DNSQuestion{}, RCodeFormErr)
			responseBytes, err := errorResponse.serialize() // Serialization should not fail here
			if err != nil {
				fmt.Printf("Error serializing FORMERR response: %v\n", err)
			} else {
				_, writeErr := udpConn.WriteToUDP(responseBytes, source)
				if writeErr != nil {
					fmt.Printf("Failed to send FORMERR response to %s: %v\n", source, writeErr)
				}
			}
			continue // Skip processing malformed request
		}

		// Process request
		var responseMessage DNSResponse
		var processingError error

		if *resolverAddr != "" && *resolverAddr != UDP_ADDRESS {
			fmt.Printf("Forwarding request (ID: %d) for %s to %s\n", request.Header.ID, request.Questions[0].Name, *resolverAddr)
			responseMessage, processingError = handleForwardRequest(request, *resolverAddr)
			if processingError != nil {
				fmt.Printf("Error forwarding request (ID: %d) to %s: %v\n", request.Header.ID, *resolverAddr, processingError)
				responseMessage = buildErrorResponse(request.Header, request.Questions, RCodeServFail)
			}
		} else {
			fmt.Printf("Handling request (ID: %d) for %s locally\n", request.Header.ID, request.Questions[0].Name)
			responseMessage = handleRequest(request)
			// processingError remains nil
		}

		// Send response
		responseBytes, err := responseMessage.serialize() // Handle potential serialization error
		if err != nil {
			fmt.Printf("Error serializing response (ID: %d) to %s: %v\n", responseMessage.Header.ID, source, err)
			// Send SERVFAIL if we can't even serialize the intended response?
			errorResponse := buildErrorResponse(request.Header, request.Questions, RCodeServFail)
			responseBytes, _ = errorResponse.serialize() // Assume error response serialization works
			if len(responseBytes) > 0 {                  // Check if error serialization worked
				_, writeErr := udpConn.WriteToUDP(responseBytes, source)
				if writeErr != nil {
					fmt.Printf("Failed to send fallback SERVFAIL response to %s: %v\n", source, writeErr)
				}
			}
			continue // Skip sending original failed serialization
		}

		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Printf("Failed to send response (ID: %d) to %s: %v\n", responseMessage.Header.ID, source, err)
		} else {
			fmt.Printf("Sent response (ID: %d, RCODE: %d) to %s\n", responseMessage.Header.ID, responseMessage.Header.RCODE, source)
		}
	}
}
