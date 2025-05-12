package main

import (
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time" // Import time package for deadlines
)

// Constants for DNS message structure and values
const (
	HEADER_SIZE               uint16 = 12
	UDP_ADDRESS               string = "127.0.0.1:2053"
	defaultBufferSize         int    = 512
	dnsTypeA                  uint16 = 1
	dnsClassIN                uint16 = 1
	RCodeNoError              uint8  = 0
	RCodeFormErr              uint8  = 1 // Format Error
	RCodeServFail             uint8  = 2 // Server Failure
	RCodeNotImplemented       uint8  = 4 // Not Implemented
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxDNSRecursionDepth      int    = 10              // For parseDomainName loop/recursion protection
	defaultTimeout                   = 2 * time.Second // Network timeout
)

// Variable for hardcoded data (cannot be const)
var hardcodedRData = []byte{8, 8, 8, 8}

// Custom error types
var (
	errBufferTooShort      = errors.New("buffer too short")
	errMalformedPacket     = errors.New("malformed packet")
	errPointerOutOfBounds  = errors.New("pointer out of bounds")
	errLabelLengthInvalid  = errors.New("invalid label length")
	errMaxRecursionReached = errors.New("max recursion depth reached")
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

// parseHeader now returns an error if buffer is too short.
func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(HEADER_SIZE) {
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, HEADER_SIZE, len(buffer))
	}
	header := DNSHeader{
		ID:      binary.BigEndian.Uint16(buffer[0:2]),
		QR:      buffer[2] >> 7,
		OPCODE:  (buffer[2] >> 3) & 0x0F,
		AA:      (buffer[2] >> 2) & 0x01,
		TC:      (buffer[2] >> 1) & 0x01,
		RD:      buffer[2] & 0x01,
		RA:      buffer[3] >> 7,
		Z:       (buffer[3] >> 4) & 0x07,
		RCODE:   buffer[3] & 0x0F,
		QDCOUNT: binary.BigEndian.Uint16(buffer[4:6]),
		ANCOUNT: binary.BigEndian.Uint16(buffer[6:8]),
		NSCOUNT: binary.BigEndian.Uint16(buffer[8:10]),
		ARCOUNT: binary.BigEndian.Uint16(buffer[10:12]),
	}
	return header, nil
}

func (header DNSHeader) serialize() []byte {
	buffer := make([]byte, HEADER_SIZE)
	binary.BigEndian.PutUint16(buffer[0:2], header.ID)
	buffer[2] = header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	buffer[3] = header.RA<<7 | header.Z<<4 | header.RCODE
	binary.BigEndian.PutUint16(buffer[4:6], header.QDCOUNT)
	binary.BigEndian.PutUint16(buffer[6:8], header.ANCOUNT)
	binary.BigEndian.PutUint16(buffer[8:10], header.NSCOUNT)
	binary.BigEndian.PutUint16(buffer[10:12], header.ARCOUNT)
	return buffer
}

type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

func (question DNSQuestion) serialize() []byte {
	// TODO: Refactor domain name serialization (Phase 3)
	buffer := []byte{}
	labels := strings.Split(question.Name, ".")
	for _, label := range labels {
		// TODO: Check label length > 63? DNS spec limit.
		buffer = append(buffer, byte(len(label)))
		buffer = append(buffer, []byte(label)...)
	}
	buffer = append(buffer, domainNameLabelTerminator)
	buffer = append(buffer, byte(question.Type>>8), byte(question.Type))
	buffer = append(buffer, byte(question.Class>>8), byte(question.Class))
	return buffer
}

type DNSResourceRecord struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
	RData    []byte
}

func (rr DNSResourceRecord) serialize() []byte {
	// TODO: Refactor domain name serialization (Phase 3)
	buffer := []byte{}
	labels := strings.Split(rr.Name, ".")
	for _, label := range labels {
		// TODO: Check label length > 63?
		buffer = append(buffer, byte(len(label)))
		buffer = append(buffer, []byte(label)...)
	}
	buffer = append(buffer, domainNameLabelTerminator)
	buffer = append(buffer, byte(rr.Type>>8), byte(rr.Type))
	buffer = append(buffer, byte(rr.Class>>8), byte(rr.Class))
	ttlBytes := make([]byte, 4)
	binary.BigEndian.PutUint32(ttlBytes, rr.TTL)
	buffer = append(buffer, ttlBytes...)
	rdLenBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(rdLenBytes, rr.RDLength)
	buffer = append(buffer, rdLenBytes...)
	buffer = append(buffer, rr.RData...)
	return buffer
}

type DNSResponse struct {
	Header          DNSHeader
	Questions       []DNSQuestion
	ResourceRecords []DNSResourceRecord
}

// parseResponse now returns an error.
func parseResponse(response []byte) (DNSResponse, error) {
	header, err := parseHeader(response)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("parsing header: %w", err)
	}

	// Check if response indicates truncation
	if header.TC == 1 {
		// Handle truncated response - perhaps retry with TCP?
		// For now, we can return an error or the partial response.
		// Let's return what we have but maybe log a warning.
		fmt.Println("Warning: Received truncated response (TC flag set)")
	}

	questions, questionsBytesConsumed, err := parseQuestions(response[HEADER_SIZE:], response, header.QDCOUNT)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("parsing questions: %w", err)
	}

	rrOffset := int(HEADER_SIZE) + questionsBytesConsumed
	if rrOffset > len(response) {
		return DNSResponse{}, fmt.Errorf("%w: offset %d after questions exceeds buffer length %d", errMalformedPacket, rrOffset, len(response))
	}

	resourceRecords, _, err := parseResourceRecords(response[rrOffset:], response, header.ANCOUNT)
	if err != nil {
		// Tolerate errors parsing RRs if the packet was truncated? Maybe not.
		return DNSResponse{}, fmt.Errorf("parsing resource records: %w", err)
	}

	// TODO: Also parse NSCOUNT and ARCOUNT sections if present

	parsedResponse := DNSResponse{
		Header:          header,
		Questions:       questions,
		ResourceRecords: resourceRecords,
		// NS, AR records omitted
	}
	return parsedResponse, nil
}

// parseResourceRecords now returns bytes consumed and error.
func parseResourceRecords(buffer []byte, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, int, error) {
	resourceRecords := make([]DNSResourceRecord, 0, numRecords)
	offset := 0
	for i := uint16(0); i < numRecords; i++ {
		if offset >= len(buffer) {
			// Allowed to have fewer records than header count indicates? Yes, e.g. truncation.
			// Let's return what we have parsed so far without error in this specific case.
			fmt.Printf("Warning: Expected %d RRs, but buffer ended after %d\n", numRecords, i)
			break
			// return nil, offset, fmt.Errorf("%w: trying to read RR %d, offset %d >= buffer length %d", errBufferTooShort, i+1, offset, len(buffer))
		}

		name, nameBytesConsumed, err := parseDomainName(buffer[offset:], fullMessage)
		if err != nil {
			return nil, offset, fmt.Errorf("parsing RR name %d: %w", i+1, err)
		}
		offset += nameBytesConsumed

		if offset+10 > len(buffer) {
			// Buffer too short for fixed fields - likely truncated packet
			fmt.Printf("Warning: Buffer too short for fixed fields of RR %d\n", i+1)
			break // Return successfully parsed records
			// return nil, offset, fmt.Errorf("%w: need 10 bytes for RR fields of RR %d, only %d remain", errBufferTooShort, i+1, len(buffer)-offset)
		}

		rrType := binary.BigEndian.Uint16(buffer[offset : offset+2])
		rrClass := binary.BigEndian.Uint16(buffer[offset+2 : offset+4])
		rrTTL := binary.BigEndian.Uint32(buffer[offset+4 : offset+8])
		rrRDLength := binary.BigEndian.Uint16(buffer[offset+8 : offset+10])
		offset += 10

		if offset+int(rrRDLength) > len(buffer) {
			// Buffer too short for RDATA - likely truncated packet
			fmt.Printf("Warning: Buffer too short for RDATA (%d bytes) of RR %d\n", rrRDLength, i+1)
			break // Return successfully parsed records
			// return nil, offset, fmt.Errorf("%w: need %d bytes for RData of RR %d, only %d remain", errBufferTooShort, rrRDLength, i+1, len(buffer)-offset)
		}
		// Create a copy of RData to avoid aliasing the underlying buffer
		rrRData := make([]byte, rrRDLength)
		copy(rrRData, buffer[offset:offset+int(rrRDLength)])
		offset += int(rrRDLength)

		resourceRecord := DNSResourceRecord{
			Name:     name,
			Type:     rrType,
			Class:    rrClass,
			TTL:      rrTTL,
			RDLength: rrRDLength,
			RData:    rrRData,
		}
		resourceRecords = append(resourceRecords, resourceRecord)
	}

	return resourceRecords, offset, nil
}

func (message DNSResponse) serialize() []byte {
	buffer := []byte{}
	buffer = append(buffer, message.Header.serialize()...)
	for _, question := range message.Questions {
		buffer = append(buffer, question.serialize()...)
	}
	for _, rr := range message.ResourceRecords {
		buffer = append(buffer, rr.serialize()...)
	}
	// TODO: Serialize NS and AR records
	return buffer
}

type DNSRequest struct {
	Header    DNSHeader
	Questions []DNSQuestion
}

// parseRequest now returns an error.
func parseRequest(request []byte) (DNSRequest, error) {
	header, err := parseHeader(request)
	if err != nil {
		return DNSRequest{}, fmt.Errorf("parsing header: %w", err)
	}

	questions, _, err := parseQuestions(request[HEADER_SIZE:], request, header.QDCOUNT)
	if err != nil {
		return DNSRequest{}, fmt.Errorf("parsing questions: %w", err)
	}

	dnsRequest := DNSRequest{
		Header:    header,
		Questions: questions,
	}
	return dnsRequest, nil
}

func (request DNSRequest) serialize() []byte {
	buffer := []byte{}
	buffer = append(buffer, request.Header.serialize()...)
	for _, question := range request.Questions {
		buffer = append(buffer, question.serialize()...)
	}
	return buffer
}

// parseQuestions now takes fullMessage for pointers, returns bytes consumed and error.
func parseQuestions(buffer []byte, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, int, error) {
	questions := make([]DNSQuestion, 0, numQuestions)
	offset := 0
	for i := uint16(0); i < numQuestions; i++ {
		if offset >= len(buffer) {
			// Expected questions not found
			return nil, offset, fmt.Errorf("%w: trying to read question %d, offset %d >= buffer length %d", errBufferTooShort, i+1, offset, len(buffer))
		}

		domainName, nameBytesConsumed, err := parseDomainName(buffer[offset:], fullMessage)
		if err != nil {
			return nil, offset, fmt.Errorf("parsing question name %d: %w", i+1, err)
		}
		offset += nameBytesConsumed

		if offset+4 > len(buffer) {
			return nil, offset, fmt.Errorf("%w: need 4 bytes for QTYPE/QCLASS of question %d, only %d remain", errBufferTooShort, i+1, len(buffer)-offset)
		}
		qType := binary.BigEndian.Uint16(buffer[offset : offset+2])
		qClass := binary.BigEndian.Uint16(buffer[offset+2 : offset+4])
		offset += 4

		question := DNSQuestion{Name: domainName, Type: qType, Class: qClass}
		questions = append(questions, question)
	}
	return questions, offset, nil
}

// parseDomainName now returns bytes consumed and error, handles pointers correctly relative to fullMessage.
func parseDomainName(buffer []byte, fullMessage []byte) (string, int, error) {
	labels := []string{}
	offset := 0
	bytesConsumed := 0
	recursionDepth := 0

	for recursionDepth < maxDNSRecursionDepth {
		if offset >= len(buffer) {
			return "", 0, fmt.Errorf("%w: reading domain name label/pointer", errBufferTooShort)
		}
		labelType := buffer[offset]

		if labelType == domainNameLabelTerminator {
			bytesConsumed = offset + 1
			break
		}

		if labelType&domainNamePointerMask == domainNamePointerMask {
			if offset+1 >= len(buffer) {
				return "", 0, fmt.Errorf("%w: reading pointer offset", errBufferTooShort)
			}
			pointerVal := int(binary.BigEndian.Uint16(buffer[offset:offset+2]) &^ (uint16(domainNamePointerMask) << 8))

			if pointerVal >= len(fullMessage) {
				return "", 0, fmt.Errorf("%w: pointer %d exceeds message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			// Protect against pointer pointing to itself or earlier in chain causing infinite loop
			// This check is basic; a full graph traversal might be needed for complex loops.
			// We rely more on maxDNSRecursionDepth.

			pointedName, _, err := parseDomainName(fullMessage[pointerVal:], fullMessage)
			if err != nil {
				return "", 0, fmt.Errorf("following pointer at offset %d: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			bytesConsumed = offset + 2
			goto EndParse
		}

		labelLength := int(labelType)
		if labelLength == 0 { // Should have been caught by terminator check
			bytesConsumed = offset + 1
			break
		}
		if labelLength > 63 {
			return "", 0, fmt.Errorf("%w: label length %d exceeds 63", errLabelLengthInvalid, labelLength)
		}
		if offset+1+labelLength > len(buffer) {
			return "", 0, fmt.Errorf("%w: need %d bytes for label data, only %d remain", errBufferTooShort, labelLength, len(buffer)-offset-1)
		}
		label := string(buffer[offset+1 : offset+1+labelLength])
		labels = append(labels, label)
		offset += 1 + labelLength
		recursionDepth++

	} // End for loop

	if recursionDepth >= maxDNSRecursionDepth {
		return "", 0, errMaxRecursionReached
	}
	if bytesConsumed == 0 { // Check if loop finished correctly
		if offset < len(buffer) && buffer[offset] == domainNameLabelTerminator {
			bytesConsumed = offset + 1
		} else {
			return "", 0, fmt.Errorf("%w: unexpected end of buffer or unterminated name", errMalformedPacket)
		}
	}

EndParse:
	// Final check on overall domain name length? Max 255 chars.
	fullName := strings.Join(labels, ".")
	if len(fullName) > 255 {
		// This check is approximate as it doesn't account for label length bytes in wire format
		fmt.Printf("Warning: Parsed domain name exceeds 255 chars: %s\n", fullName)
	}
	return fullName, bytesConsumed, nil
}

// handleRequest prepares a simple response for known query types.
// It does not return an error itself in this simple implementation.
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
			// For unhandled types (like AAAA) or if handleQuestion logic failed (it can't here)
			// Still return NoError, as we aren't authoritative.
			rCode = RCodeNoError
		} else {
			rCode = RCodeNoError
		}
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0,
		TC:      0,
		RD:      request.Header.RD,
		RA:      0, // No recursion available locally
		Z:       0,
		RCODE:   rCode,
		QDCOUNT: request.Header.QDCOUNT,
		ANCOUNT: uint16(len(resourceRecords)),
		NSCOUNT: 0,
		ARCOUNT: 0,
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions,
		ResourceRecords: resourceRecords,
	}
}

// handleForwardRequest now returns an error for network or parsing issues.
func handleForwardRequest(request DNSRequest, udpResolverAddr string) (DNSResponse, error) {
	conn, err := net.DialTimeout("udp", udpResolverAddr, defaultTimeout) // Use DialTimeout
	if err != nil {
		// Return error instead of crafting response here
		return DNSResponse{}, fmt.Errorf("failed to dial upstream resolver %s: %w", udpResolverAddr, err)
	}
	defer conn.Close()

	combinedResourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, defaultBufferSize)
	var firstUpstreamResponse *DNSResponse // To potentially copy RCODE from

	// Forward each question individually
	for i, question := range request.Questions {
		forwardRequest := DNSRequest{
			Header:    request.Header,
			Questions: []DNSQuestion{question},
		}
		forwardRequest.Header.QDCOUNT = 1

		// Set write deadline
		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSResponse{}, fmt.Errorf("failed to set write deadline: %w", err)
		}

		_, err = conn.Write(forwardRequest.serialize())
		if err != nil {
			// Log specific question failure but continue if possible? Or fail entire request?
			// Let's fail the entire forward operation for simplicity on first error.
			return DNSResponse{}, fmt.Errorf("failed to write request for question %s: %w", question.Name, err)
		}

		// Set read deadline
		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSResponse{}, fmt.Errorf("failed to set read deadline: %w", err)
		}

		n, err := conn.Read(responseBuffer)
		if err != nil {
			// Check for timeout error specifically?
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				return DNSResponse{}, fmt.Errorf("timeout reading response for question %s from %s", question.Name, udpResolverAddr)
			}
			return DNSResponse{}, fmt.Errorf("failed to read response for question %s: %w", question.Name, err)
		}

		// Parse upstream response, return error if parsing fails
		resolverResponse, err := parseResponse(responseBuffer[:n])
		if err != nil {
			return DNSResponse{}, fmt.Errorf("failed to parse upstream response for question %s: %w", question.Name, err)
		}

		if i == 0 {
			firstUpstreamResponse = &resolverResponse // Keep first response for header flags/RCODE
		}

		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)

		// Optional: Break early if upstream indicated an error RCODE?
		// if resolverResponse.Header.RCODE != RCodeNoError { break }
	}

	// Construct final response header
	finalRCode := RCodeNoError // Default
	recursionAvailable := uint8(0)

	if firstUpstreamResponse != nil {
		// Use RCODE from first successful upstream response? Or be more sophisticated?
		finalRCode = firstUpstreamResponse.Header.RCODE
		recursionAvailable = firstUpstreamResponse.Header.RA // Copy RA bit from upstream
	} else if request.Header.QDCOUNT > 0 {
		// No successful upstream responses received for any question
		finalRCode = RCodeServFail // Indicate server failure if forwarding yielded nothing
	}
	// Override RCODE if original request was non-standard query
	if request.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0, // Not authoritative
		TC:      0, // Assume not truncated (simplification)
		RD:      request.Header.RD,
		RA:      recursionAvailable, // Use RA from upstream if available
		Z:       0,
		RCODE:   finalRCode,
		QDCOUNT: request.Header.QDCOUNT,
		ANCOUNT: uint16(len(combinedResourceRecords)),
		NSCOUNT: 0, // Simplification: Assume no NS records
		ARCOUNT: 0, // Simplification: Assume no AR records
	}

	finalResponse := DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions,
		ResourceRecords: combinedResourceRecords,
	}

	return finalResponse, nil // Return success
}

// handleQuestion provides a hardcoded response for A IN questions.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	rr := DNSResourceRecord{
		Name:     question.Name,
		Type:     dnsTypeA,
		Class:    dnsClassIN,
		TTL:      defaultTTL,
		RDLength: uint16(len(hardcodedRData)),
		RData:    hardcodedRData,
	}
	return rr
}

// buildErrorResponse creates a simple DNS response with an error RCODE.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSResponse {
	return DNSResponse{
		Header: DNSHeader{
			ID:      requestHeader.ID, // Match request ID
			QR:      1,                // This is a response
			OPCODE:  requestHeader.OPCODE,
			AA:      0,
			TC:      0,
			RD:      requestHeader.RD, // Echo RD
			RA:      0,                // Recursion not available for error response
			Z:       0,
			RCODE:   rcode,                  // The error code
			QDCOUNT: uint16(len(questions)), // Echo question count
			ANCOUNT: 0,
			NSCOUNT: 0,
			ARCOUNT: 0,
		},
		Questions:       questions, // Echo questions back
		ResourceRecords: []DNSResourceRecord{},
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
		// Read incoming request
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			// Log error and continue listening if possible
			// If the listener is closed, the loop will break naturally.
			fmt.Printf("Error receiving data: %v\n", err)
			continue
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)
		requestData := buf[:size]

		// Parse request
		request, err := parseRequest(requestData)
		if err != nil {
			fmt.Printf("Error parsing request from %s: %v\n", source, err)
			// Send FORMERR response back to client
			errorResponse := buildErrorResponse(DNSHeader{ID: 0}, []DNSQuestion{}, RCodeFormErr) // Use ID 0 if header parsing failed
			// Try to extract ID if header parsing succeeded partially? For now, use 0 or request.Header.ID if available.
			// Since parseRequest returns error early, request.Header might not be populated.
			// Let's try to parse just the ID for the error response.
			if len(requestData) >= 2 {
				errorResponse.Header.ID = binary.BigEndian.Uint16(requestData[0:2])
			}

			responseBytes := errorResponse.serialize()
			_, writeErr := udpConn.WriteToUDP(responseBytes, source)
			if writeErr != nil {
				fmt.Printf("Failed to send FORMERR response to %s: %v\n", source, writeErr)
			}
			continue // Skip processing this malformed request
		}

		// Process request (forward or handle locally)
		var responseMessage DNSResponse
		var processingError error // To hold potential error from handlers

		if *resolverAddr != "" && *resolverAddr != UDP_ADDRESS {
			fmt.Printf("Forwarding request (ID: %d) for %s to %s\n", request.Header.ID, request.Questions[0].Name, *resolverAddr)
			responseMessage, processingError = handleForwardRequest(request, *resolverAddr)
			if processingError != nil {
				fmt.Printf("Error forwarding request (ID: %d) to %s: %v\n", request.Header.ID, *resolverAddr, processingError)
				// Create SERVFAIL response if forwarding failed
				responseMessage = buildErrorResponse(request.Header, request.Questions, RCodeServFail)
				// Fall through to serialize and send the error response
			}
		} else {
			fmt.Printf("Handling request (ID: %d) for %s locally\n", request.Header.ID, request.Questions[0].Name)
			// handleRequest currently doesn't return an error
			responseMessage = handleRequest(request)
			// processingError remains nil
		}

		// Send response (either success or error response)
		responseBytes := responseMessage.serialize()
		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Printf("Failed to send response (ID: %d) to %s: %v\n", responseMessage.Header.ID, source, err)
		} else {
			fmt.Printf("Sent response (ID: %d, RCODE: %d) to %s\n", responseMessage.Header.ID, responseMessage.Header.RCODE, source)
		}
	}
}
