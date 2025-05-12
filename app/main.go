package main

import (
	"encoding/binary"
	"errors" // Import errors package for sentinel errors (optional)
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
)

// Constants for DNS message structure and values
const (
	HEADER_SIZE               uint16 = 12
	UDP_ADDRESS               string = "127.0.0.1:2053"
	defaultBufferSize         int    = 512
	dnsTypeA                  uint16 = 1
	dnsClassIN                uint16 = 1
	RCodeNoError              uint8  = 0
	RCodeNotImplemented       uint8  = 4
	RCodeServFail             uint8  = 2
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxDNSRecursionDepth      int    = 10 // For parseDomainName loop/recursion protection
)

// Variable for hardcoded data (cannot be const)
var hardcodedRData = []byte{8, 8, 8, 8}

// Custom error types (optional but good practice)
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
	// Serialization doesn't typically error unless input struct is invalid,
	// which shouldn't happen with Go's type system here.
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
	// Use binary package for consistency?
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

	// Pass the slice *after* the header, and the full message for pointer context
	questions, questionsBytesConsumed, err := parseQuestions(response[HEADER_SIZE:], response, header.QDCOUNT)
	if err != nil {
		return DNSResponse{}, fmt.Errorf("parsing questions: %w", err)
	}

	// Calculate offset for resource records
	rrOffset := int(HEADER_SIZE) + questionsBytesConsumed
	if rrOffset > len(response) {
		// This indicates an issue with questionsBytesConsumed calculation or short packet
		return DNSResponse{}, fmt.Errorf("%w: offset %d after questions exceeds buffer length %d", errMalformedPacket, rrOffset, len(response))
	}

	// Pass the slice *after* the questions, and the full message for pointer context
	resourceRecords, _, err := parseResourceRecords(response[rrOffset:], response, header.ANCOUNT)
	if err != nil {
		// Note: We ignore bytes consumed by RRs for now, but could check total length.
		return DNSResponse{}, fmt.Errorf("parsing resource records: %w", err)
	}

	// TODO: Also parse NSCOUNT and ARCOUNT sections if present

	parsedResponse := DNSResponse{
		Header:          header,
		Questions:       questions,
		ResourceRecords: resourceRecords,
	}
	return parsedResponse, nil
}

// parseResourceRecords now returns bytes consumed and error.
func parseResourceRecords(buffer []byte, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, int, error) {
	resourceRecords := make([]DNSResourceRecord, 0, numRecords)
	offset := 0
	for i := uint16(0); i < numRecords; i++ {
		if offset >= len(buffer) {
			return nil, offset, fmt.Errorf("%w: trying to read RR %d, offset %d >= buffer length %d", errBufferTooShort, i+1, offset, len(buffer))
		}

		// Pass slice starting at current offset, and full message for pointers
		name, nameBytesConsumed, err := parseDomainName(buffer[offset:], fullMessage)
		if err != nil {
			return nil, offset, fmt.Errorf("parsing RR name %d: %w", i+1, err)
		}
		offset += nameBytesConsumed

		// Check buffer length for fixed RR fields (Type, Class, TTL, RDLength = 10 bytes)
		if offset+10 > len(buffer) {
			return nil, offset, fmt.Errorf("%w: need 10 bytes for RR fields of RR %d, only %d remain", errBufferTooShort, i+1, len(buffer)-offset)
		}

		rrType := binary.BigEndian.Uint16(buffer[offset : offset+2])
		rrClass := binary.BigEndian.Uint16(buffer[offset+2 : offset+4])
		rrTTL := binary.BigEndian.Uint32(buffer[offset+4 : offset+8])
		rrRDLength := binary.BigEndian.Uint16(buffer[offset+8 : offset+10])
		offset += 10

		// Check buffer length for RData
		if offset+int(rrRDLength) > len(buffer) {
			return nil, offset, fmt.Errorf("%w: need %d bytes for RData of RR %d, only %d remain", errBufferTooShort, rrRDLength, i+1, len(buffer)-offset)
		}
		rrRData := buffer[offset : offset+int(rrRDLength)]
		offset += int(rrRDLength)

		resourceRecord := DNSResourceRecord{
			Name:     name,
			Type:     rrType,
			Class:    rrClass,
			TTL:      rrTTL,
			RDLength: rrRDLength,
			RData:    rrRData, // Make a copy? rrRData := append([]byte{}, buffer[offset:offset+int(rrRDLength)]...)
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

	// Pass the slice *after* the header, and the full message for pointer context
	questions, _, err := parseQuestions(request[HEADER_SIZE:], request, header.QDCOUNT)
	if err != nil {
		// Note: We ignore bytes consumed by questions for now, but could check total length.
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
			return nil, offset, fmt.Errorf("%w: trying to read question %d, offset %d >= buffer length %d", errBufferTooShort, i+1, offset, len(buffer))
		}

		// Pass slice starting at current offset, and full message for pointers
		domainName, nameBytesConsumed, err := parseDomainName(buffer[offset:], fullMessage)
		if err != nil {
			return nil, offset, fmt.Errorf("parsing question name %d: %w", i+1, err)
		}
		offset += nameBytesConsumed

		// Check buffer length for QType and QClass (4 bytes)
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
	offset := 0         // Current position within the 'buffer' slice
	bytesConsumed := 0  // Total bytes consumed from the 'buffer' slice for this name
	recursionDepth := 0 // Protection against pointer loops

	for recursionDepth < maxDNSRecursionDepth {
		if offset >= len(buffer) {
			return "", 0, fmt.Errorf("%w: reading domain name label/pointer", errBufferTooShort)
		}
		labelType := buffer[offset]

		// Check for termination
		if labelType == domainNameLabelTerminator {
			bytesConsumed = offset + 1 // Consume the terminator
			break
		}

		// Check for pointer
		if labelType&domainNamePointerMask == domainNamePointerMask {
			if offset+1 >= len(buffer) {
				return "", 0, fmt.Errorf("%w: reading pointer offset", errBufferTooShort)
			}
			pointerVal := int(binary.BigEndian.Uint16(buffer[offset:offset+2]) &^ (uint16(domainNamePointerMask) << 8)) // Mask out 0xC000

			if pointerVal >= len(fullMessage) {
				return "", 0, fmt.Errorf("%w: pointer %d exceeds message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}

			// Recursively parse the name at the pointer location *within the full message*
			// We don't consume bytes from the recursive call for *this* level's count.
			pointedName, _, err := parseDomainName(fullMessage[pointerVal:], fullMessage)
			if err != nil {
				return "", 0, fmt.Errorf("following pointer at offset %d: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			bytesConsumed = offset + 2 // Pointers always consume 2 bytes from the current buffer position
			// A pointer always terminates the current name encoding segment.
			goto EndParse // Use goto for clarity to jump out after pointer handling
		}

		// Handle normal label
		labelLength := int(labelType)
		if labelLength == 0 { // Should have been caught by terminator check, but safety first
			bytesConsumed = offset + 1
			break
		}
		if labelLength > 63 { // DNS label length limit
			return "", 0, fmt.Errorf("%w: label length %d exceeds 63", errLabelLengthInvalid, labelLength)
		}

		// Check if label data fits in the current buffer slice
		if offset+1+labelLength > len(buffer) {
			return "", 0, fmt.Errorf("%w: need %d bytes for label data, only %d remain", errBufferTooShort, labelLength, len(buffer)-offset-1)
		}
		label := string(buffer[offset+1 : offset+1+labelLength])
		labels = append(labels, label)
		offset += 1 + labelLength // Move past the length byte and the label data
		recursionDepth++          // Count labels/pointers followed

	} // End for loop

	if recursionDepth >= maxDNSRecursionDepth {
		return "", 0, errMaxRecursionReached
	}

	// If loop finished normally (hit terminator), bytesConsumed needs setting
	if bytesConsumed == 0 && offset < len(buffer) && buffer[offset] == domainNameLabelTerminator {
		bytesConsumed = offset + 1
	} else if bytesConsumed == 0 {
		// Reached end of buffer without terminator or pointer? Malformed.
		return "", 0, fmt.Errorf("%w: unexpected end of buffer while parsing domain name", errMalformedPacket)
	}

EndParse:
	return strings.Join(labels, "."), bytesConsumed, nil
}

func handleRequest(request DNSRequest) DNSResponse {
	resourceRecords := []DNSResourceRecord{}
	// Only prepare answers for questions of type A and class IN.
	for _, question := range request.Questions {
		if question.Type == dnsTypeA && question.Class == dnsClassIN {
			resourceRecords = append(resourceRecords, handleQuestion(question))
		}
	}

	var rCode uint8
	if request.Header.OPCODE != 0 {
		rCode = RCodeNotImplemented
	} else {
		// Basic check: No answers found for standard query.
		// A better server might return NXDOMAIN (3) if authoritative and name doesn't exist.
		// Here, just return NoError.
		if request.Header.QDCOUNT > 0 && len(resourceRecords) == 0 {
			rCode = RCodeNoError // Or maybe NXDomain? Sticking with NoError.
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
		RA:      0,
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

// handleForwardRequest now needs to handle potential parseResponse errors.
func handleForwardRequest(request DNSRequest, udpResolverAddr string) DNSResponse {
	// TODO (Step 5): Change signature to return error, handle errors better.
	conn, err := net.Dial("udp", udpResolverAddr)
	if err != nil {
		fmt.Println("Failed to dial UDP resolver address:", err)
		errorHeader := request.Header
		errorHeader.QR = 1
		errorHeader.RCODE = RCodeServFail
		errorHeader.ANCOUNT = 0
		errorHeader.NSCOUNT = 0
		errorHeader.ARCOUNT = 0
		return DNSResponse{Header: errorHeader, Questions: request.Questions}
	}
	defer conn.Close()

	combinedResourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, defaultBufferSize)

	for _, question := range request.Questions {
		forwardRequest := DNSRequest{
			Header:    request.Header,
			Questions: []DNSQuestion{question},
		}
		forwardRequest.Header.QDCOUNT = 1

		_, err = conn.Write(forwardRequest.serialize())
		if err != nil {
			fmt.Println("Failed to write resolver request for question", question.Name, ":", err)
			continue
		}

		// TODO (Step 5): Add read deadline
		n, err := conn.Read(responseBuffer)
		if err != nil {
			fmt.Println("Failed to read resolver response for question", question.Name, ":", err)
			continue
		}

		// Check for errors parsing the upstream response
		resolverResponse, err := parseResponse(responseBuffer[:n])
		if err != nil {
			fmt.Printf("Failed to parse resolver response for question %s: %v\n", question.Name, err)
			// What RCODE to return? Let's default to SERVFAIL if parsing fails.
			// TODO: Improve error handling - maybe stop forwarding or use the RCODE if parse error?
			// For now, just skip adding records from this failed parse.
			continue
		}
		// TODO: Check resolverResponse.Header.RCODE here and potentially use it for final RCODE

		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)
	}

	var finalRCode uint8
	if request.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented
	} else {
		// Simplified: Return NoError even if no answers found via forwarding
		finalRCode = RCodeNoError
		// A better approach might check if *any* upstream response indicated NXDOMAIN (3)
		// or if all failed (SERVFAIL - 2)
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0,
		TC:      0,
		RD:      request.Header.RD,
		RA:      1, // Indicate recursion was available via forwarder
		Z:       0,
		RCODE:   finalRCode,
		QDCOUNT: request.Header.QDCOUNT,
		ANCOUNT: uint16(len(combinedResourceRecords)),
		NSCOUNT: 0,
		ARCOUNT: 0,
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions,
		ResourceRecords: combinedResourceRecords,
	}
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
		// TODO (Step 5): Handle Read error more gracefully
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			break // Simple break for now
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)

		requestData := buf[:size]
		// Handle potential parsing errors
		request, err := parseRequest(requestData)
		if err != nil {
			fmt.Printf("Error parsing request from %s: %v\n", source, err)
			// TODO (Step 5): Send FORMERR response? Continue instead of processing bad request.
			continue
		}

		// Log parsed request details (optional)
		// fmt.Println("Parsed request header:", request.Header)
		// if len(request.Questions) > 0 {
		//	 fmt.Println("Parsed first question:", request.Questions[0])
		// }

		var responseBytes []byte
		if *resolverAddr != "" && *resolverAddr != UDP_ADDRESS {
			fmt.Println("Forwarding request to:", *resolverAddr)
			// TODO (Step 5): Handle errors from handleForwardRequest if signature changes
			responseMessage := handleForwardRequest(request, *resolverAddr)
			responseBytes = responseMessage.serialize()
		} else {
			fmt.Println("Handling request locally")
			responseMessage := handleRequest(request)
			responseBytes = responseMessage.serialize()
		}

		// TODO (Step 5): Handle Write error better
		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Println("Failed to send response to", source, ":", err)
		}
	}
}
