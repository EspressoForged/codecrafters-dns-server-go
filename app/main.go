package main

import (
	"bytes"
	"encoding/binary"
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
)

// Variable for hardcoded data (cannot be const)
var hardcodedRData = []byte{8, 8, 8, 8}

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

func parseHeader(buffer []byte) DNSHeader {
	// Note: Bitmask/shift magic numbers remain for now, potentially define later if needed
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
	return header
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
	buffer := []byte{}
	labels := strings.Split(question.Name, ".")
	for _, label := range labels {
		buffer = append(buffer, byte(len(label)))
		buffer = append(buffer, []byte(label)...)
	}
	buffer = append(buffer, domainNameLabelTerminator) // Use constant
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
	buffer := []byte{}
	labels := strings.Split(rr.Name, ".")
	for _, label := range labels {
		buffer = append(buffer, byte(len(label)))
		buffer = append(buffer, []byte(label)...)
	}
	buffer = append(buffer, domainNameLabelTerminator) // Use constant
	buffer = append(buffer, byte(rr.Type>>8), byte(rr.Type))
	buffer = append(buffer, byte(rr.Class>>8), byte(rr.Class))
	buffer = append(buffer, byte(rr.TTL>>24), byte(rr.TTL>>16), byte(rr.TTL>>8), byte(rr.TTL))
	buffer = append(buffer, byte(rr.RDLength>>8), byte(rr.RDLength))
	buffer = append(buffer, rr.RData...)
	return buffer
}

type DNSResponse struct {
	Header          DNSHeader
	Questions       []DNSQuestion
	ResourceRecords []DNSResourceRecord
}

func parseResponse(response []byte) DNSResponse {
	header := parseHeader(response)
	questions := parseQuestions(response, header.QDCOUNT)
	resourceRecords := parseResourceRecords(response, header.QDCOUNT, header.ANCOUNT)
	parsedResponse := DNSResponse{
		Header:          header,
		Questions:       questions,
		ResourceRecords: resourceRecords,
	}
	return parsedResponse
}

func parseResourceRecords(buffer []byte, numQuestions uint16, numResourceRecords uint16) []DNSResourceRecord {
	resourceRecords := []DNSResourceRecord{}
	offset := HEADER_SIZE
	// Note: Offset calculation 5 and 10 remain magic numbers, pending structure refactor
	for i := uint16(0); i < numQuestions; i++ {
		// This calculation is fragile and depends on parseDomainName not using pointers,
		// and parseQuestions setting specific Type/Class.
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		offset += length + 1 + 2 + 2 // name + terminator + type + class
	}

	for i := uint16(0); i < numResourceRecords; i++ {
		// This is also fragile, assumes name is not a pointer for length calculation.
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		resourceRecord := DNSResourceRecord{Name: "", Type: 0, Class: 0, TTL: 0, RDLength: 0, RData: []byte{}}
		// TODO: parseDomainName needs to handle offset advancement and errors
		resourceRecord.Name = parseDomainName(buffer[offset:offset+length+1], buffer)
		offset += length + 1 // name + terminator
		// TODO: Add boundary checks before slicing!
		resourceRecord.Type = binary.BigEndian.Uint16(buffer[offset : offset+2])
		resourceRecord.Class = binary.BigEndian.Uint16(buffer[offset+2 : offset+4])
		resourceRecord.TTL = binary.BigEndian.Uint32(buffer[offset+4 : offset+8])
		resourceRecord.RDLength = binary.BigEndian.Uint16(buffer[offset+8 : offset+10])
		resourceRecord.RData = buffer[offset+10 : offset+10+resourceRecord.RDLength]
		resourceRecords = append(resourceRecords, resourceRecord)
		offset += 10 + resourceRecord.RDLength // type + class + ttl + rdlength + rdata length
	}

	return resourceRecords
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
	return buffer
}

type DNSRequest struct {
	Header    DNSHeader
	Questions []DNSQuestion
}

func parseRequest(request []byte) DNSRequest {
	// TODO: Add error handling
	header := parseHeader(request)
	questions := parseQuestions(request, header.QDCOUNT)
	dnsRequest := DNSRequest{
		Header:    header,
		Questions: questions,
	}
	return dnsRequest
}

func (request DNSRequest) serialize() []byte {
	buffer := []byte{}
	buffer = append(buffer, request.Header.serialize()...)
	for _, question := range request.Questions {
		buffer = append(buffer, question.serialize()...)
	}
	return buffer
}

func parseQuestions(buffer []byte, numQuestions uint16) []DNSQuestion {
	questions := []DNSQuestion{}
	offset := HEADER_SIZE
	// TODO: Add error handling and better offset management
	for i := uint16(0); i < numQuestions; i++ {
		// This calculation is fragile and assumes no pointers in the name
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		domainName := parseDomainName(buffer[offset:offset+length+1], buffer)
		// Use constants for Type and Class
		// TODO: Should read Type/Class from buffer instead of hardcoding!
		// qType := binary.BigEndian.Uint16(buffer[offset+length+1 : offset+length+3])
		// qClass := binary.BigEndian.Uint16(buffer[offset+length+3 : offset+length+5])
		question := DNSQuestion{Name: domainName, Type: dnsTypeA, Class: dnsClassIN}
		questions = append(questions, question)
		offset += length + 1 + 2 + 2 // length of name + null term (1) + type (2) + class (2)
	}
	return questions
}

func parseDomainName(buffer []byte, source []byte) string {
	// TODO: Refactor to handle offsets better, return errors, and prevent loops.
	offset := 0
	labels := []string{}
	recursionGuard := 0 // Simple protection
	maxRecursion := 10

	for recursionGuard < maxRecursion {
		// Handle termination
		if offset >= len(buffer) || buffer[offset] == domainNameLabelTerminator { // Use constant
			break
		}
		// Handle pointers
		if buffer[offset]&domainNamePointerMask == domainNamePointerMask { // Use constant
			if offset+1 >= len(buffer) {
				fmt.Println("Error: Malformed pointer in domain name - buffer too short")
				break
			}
			// Note: 0x3FFF mask remains for pointer offset extraction
			ptr := int(binary.BigEndian.Uint16(buffer[offset:offset+2]) & 0x3FFF)
			if ptr >= len(source) {
				fmt.Println("Error: Pointer offset out of bounds in domain name")
				break
			}
			// Recursive call needs improvement: should pass full buffer and offset `ptr`.
			// Also needs to return bytes consumed.
			// For now, find terminator and parse that segment (potentially incorrect if nested pointers exist).
			endOfPointedName := bytes.Index(source[ptr:], []byte{domainNameLabelTerminator}) // Use constant
			if endOfPointedName == -1 {
				// Maybe the pointed-to name itself ends in a pointer? This simple Index won't find it.
				fmt.Println("Error: Could not find null terminator for pointed domain name (or complex pointer)")
				break
			}
			// This recursive call is problematic and likely bug source for complex names.
			labels = append(labels, parseDomainName(source[ptr:ptr+endOfPointedName+1], source))
			offset += 2 // Pointers are always 2 bytes.
			// Pointer always terminates this part of the name encoding.
			break
		} else {
			// Handle labels
			length := int(buffer[offset])
			// Check label length against buffer bounds
			if offset+1+length > len(buffer) {
				fmt.Println("Error: Malformed label in domain name - length exceeds buffer")
				break
			}
			label := string(buffer[offset+1 : offset+length+1])
			labels = append(labels, label)
			offset += length + 1
		}
		recursionGuard++
	}
	if recursionGuard >= maxRecursion {
		fmt.Println("Warning: Exceeded recursion depth parsing domain name (possible pointer loop?)")
	}
	return strings.Join(labels, ".")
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
	// RCODE logic: NotImp if non-standard OPCODE, otherwise NoError.
	// This doesn't handle cases like "unsupported query type" well.
	if request.Header.OPCODE != 0 {
		rCode = RCodeNotImplemented // Use constant
	} else {
		// Should potentially return NXDOMAIN (3) if QDCOUNT > 0 but ANCOUNT == 0?
		// Sticking to NoError for now.
		rCode = RCodeNoError // Use constant
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0, // We are not authoritative
		TC:      0,
		RD:      request.Header.RD, // Echo RD bit
		RA:      0,                 // We don't offer recursion directly
		Z:       0,
		RCODE:   rCode,
		QDCOUNT: request.Header.QDCOUNT,
		ANCOUNT: uint16(len(resourceRecords)),
		NSCOUNT: 0,
		ARCOUNT: 0,
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions, // Echo questions
		ResourceRecords: resourceRecords,
	}
}

func handleForwardRequest(request DNSRequest, udpResolverAddr string) DNSResponse {
	// TODO: Return error properly instead of printing and returning crafted error response.
	conn, err := net.Dial("udp", udpResolverAddr)
	if err != nil {
		fmt.Println("Failed to dial UDP resolver address:", err)
		errorHeader := request.Header
		errorHeader.QR = 1
		errorHeader.RCODE = RCodeServFail // Use constant
		errorHeader.ANCOUNT = 0
		errorHeader.NSCOUNT = 0
		errorHeader.ARCOUNT = 0
		return DNSResponse{Header: errorHeader, Questions: request.Questions}
	}
	defer conn.Close()

	combinedResourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, defaultBufferSize) // Use constant

	// Forward each question individually (original logic)
	for _, question := range request.Questions {
		forwardRequest := DNSRequest{
			Header:    request.Header, // Re-use most of header (incl ID)
			Questions: []DNSQuestion{question},
		}
		forwardRequest.Header.QDCOUNT = 1 // Only 1 question

		// TODO: Handle write errors better
		_, err = conn.Write(forwardRequest.serialize())
		if err != nil {
			fmt.Println("Failed to write resolver request for question", question.Name, ":", err)
			continue // Skip this question
		}

		// TODO: Add Read deadline
		// TODO: Handle read errors better
		n, err := conn.Read(responseBuffer)
		if err != nil {
			fmt.Println("Failed to read resolver response for question", question.Name, ":", err)
			continue // Skip this question
		}

		// TODO: Handle parsing errors from upstream response
		resolverResponse := parseResponse(responseBuffer[:n])
		// TODO: Check resolverResponse.Header.RCODE
		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)
	}

	// Construct final response header
	var finalRCode uint8
	// Simple RCODE logic: NotImp if non-standard query, otherwise NoError.
	// Does not reflect potential errors from upstream (like NXDOMAIN or SERVFAIL).
	if request.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented // Use constant
	} else {
		finalRCode = RCodeNoError // Use constant (even if no answers found)
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID, // Match original request ID
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0,                 // Response is not authoritative
		TC:      0,                 // Assume response not truncated (simplification)
		RD:      request.Header.RD, // Echo RD
		RA:      1,                 // Recursion was available (via the forwarder)
		Z:       0,
		RCODE:   finalRCode,                           // Use determined RCode
		QDCOUNT: request.Header.QDCOUNT,               // Original question count
		ANCOUNT: uint16(len(combinedResourceRecords)), // Number of answers collected
		NSCOUNT: 0,                                    // Assume no NS records from upstream
		ARCOUNT: 0,                                    // Assume no AR records from upstream
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions, // Echo original questions
		ResourceRecords: combinedResourceRecords,
	}
}

// handleQuestion provides a hardcoded response for A IN questions.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	rr := DNSResourceRecord{
		Name:     question.Name,
		Type:     dnsTypeA,                    // Use constant
		Class:    dnsClassIN,                  // Use constant
		TTL:      defaultTTL,                  // Use constant
		RDLength: uint16(len(hardcodedRData)), // Calculate length from data var
		RData:    hardcodedRData,              // Use data var
	}
	return rr
}

func main() {
	fmt.Println("Logs from your program will appear here!")

	// Define command-line flag for the resolver address
	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	// Parse the flags provided during execution
	flag.Parse()

	udpAddr, err := net.ResolveUDPAddr("udp", UDP_ADDRESS)
	if err != nil {
		fmt.Println("Failed to resolve UDP address:", err)
		// Use os.Exit for clearer failure indication in main
		os.Exit(1)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Println("Failed to bind to address:", err)
		os.Exit(1)
	}
	defer udpConn.Close()

	// Optional: Log listening address and forwarder if set
	fmt.Printf("DNS Server listening on %s\n", UDP_ADDRESS)
	if *resolverAddr != "" {
		fmt.Printf("Forwarding enabled to: %s\n", *resolverAddr)
	}

	buf := make([]byte, defaultBufferSize) // Use constant

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			// Consider continuing instead of breaking, unless error is fatal (e.g., listener closed)
			break
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)

		requestData := buf[:size]
		// TODO: Handle parsing errors from parseRequest
		request := parseRequest(requestData)
		fmt.Println("Parsed request header:", request.Header)
		// Avoid potential panic if Questions slice is empty
		if len(request.Questions) > 0 {
			fmt.Println("Parsed first question:", request.Questions[0])
		}

		var responseBytes []byte
		// Use the parsed flag value (dereferenced pointer)
		// Check if resolver address is non-empty and not the same as our listen address
		if *resolverAddr != "" && *resolverAddr != UDP_ADDRESS {
			fmt.Println("Forwarding request to:", *resolverAddr)
			// TODO: Handle errors from handleForwardRequest
			responseMessage := handleForwardRequest(request, *resolverAddr)
			responseBytes = responseMessage.serialize()
		} else {
			fmt.Println("Handling request locally")
			responseMessage := handleRequest(request)
			responseBytes = responseMessage.serialize()
		}

		// TODO: Handle errors from WriteToUDP
		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
