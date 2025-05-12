package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strings"
)

const HEADER_SIZE uint16 = 12
const UDP_ADDRESS string = "127.0.0.1:2053"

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
	buffer = append(buffer, 0x00)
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
	buffer = append(buffer, 0x00)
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
	for i := uint16(0); i < numQuestions; i++ {
		length := uint16(bytes.Index(buffer[offset:], []byte{0}))
		offset += length + 5
	}

	for i := uint16(0); i < numResourceRecords; i++ {
		length := uint16(bytes.Index(buffer[offset:], []byte{0}))
		resourceRecord := DNSResourceRecord{Name: "", Type: 0, Class: 0, TTL: 0, RDLength: 0, RData: []byte{}}
		resourceRecord.Name = parseDomainName(buffer[offset:offset+length+1], buffer)
		offset += length + 1
		resourceRecord.Type = binary.BigEndian.Uint16(buffer[offset : offset+2])
		resourceRecord.Class = binary.BigEndian.Uint16(buffer[offset+2 : offset+4])
		resourceRecord.TTL = binary.BigEndian.Uint32(buffer[offset+4 : offset+8])
		resourceRecord.RDLength = binary.BigEndian.Uint16(buffer[offset+8 : offset+10])
		resourceRecord.RData = buffer[offset+10 : offset+10+resourceRecord.RDLength]
		resourceRecords = append(resourceRecords, resourceRecord)
		offset += 10 + resourceRecord.RDLength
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
	for i := uint16(0); i < numQuestions; i++ {
		length := uint16(bytes.Index(buffer[offset:], []byte{0}))
		// Changed variable name
		domainName := parseDomainName(buffer[offset:offset+length+1], buffer)
		// Hardcoded Type=1 (A record), Class=1 (IN)
		question := DNSQuestion{Name: domainName, Type: 1, Class: 1}
		questions = append(questions, question)
		offset += length + 5 // length of name + null term (1) + type (2) + class (2)
	}
	return questions
}

func parseDomainName(buffer []byte, source []byte) string {
	offset := 0
	labels := []string{}
	for {
		// Handle termination
		if offset >= len(buffer) || buffer[offset] == 0 {
			break
		}
		// Handle pointers
		if buffer[offset]&0xC0 == 0xC0 {
			// Ensure there are enough bytes for the pointer offset
			if offset+1 >= len(buffer) {
				fmt.Println("Error: Malformed pointer in domain name - buffer too short")
				break // Or return an error indication?
			}
			// Extract pointer offset (masking out the top two bits 0xC0)
			ptr := int(binary.BigEndian.Uint16(buffer[offset:offset+2]) & 0x3FFF)
			// Ensure the pointer is within the bounds of the source message
			if ptr >= len(source) {
				fmt.Println("Error: Pointer offset out of bounds in domain name")
				break // Or return an error indication?
			}
			// Recursively parse the name at the pointer location
			// Find the end of the name at the pointed location to avoid infinite loops if structure is complex
			// This simple approach might fail on nested pointers within the target.
			// A better approach would pass the full source buffer and current offset to parseDomainName recursively.
			// For now, let's find the null terminator from the pointer start
			endOfPointedName := bytes.Index(source[ptr:], []byte{0})
			if endOfPointedName == -1 {
				fmt.Println("Error: Could not find null terminator for pointed domain name")
				// Decide how to handle, maybe return what's parsed so far or an empty string?
				break
			}
			// Recursively parse the name segment pointed to
			// Note: Passing source[ptr:ptr+endOfPointedName+1] can be problematic if that segment *also* contains pointers.
			// A robust solution requires passing the full source buffer and the offset 'ptr' to the recursive call.
			// Let's simplify for now and assume the pointed name is self-contained or ends simply.
			// A safer recursive call: parseDomainName(source[ptr:], source) - but needs loop protection.
			// For this version, let's just parse the segment directly found.
			labels = append(labels, parseDomainName(source[ptr:ptr+endOfPointedName+1], source))
			offset += 2 // Pointers are always 2 bytes long
			// Pointers signify the end of the name segment they are in.
			break
		} else {
			// Handle labels
			length := int(buffer[offset])
			// Ensure the label length doesn't exceed buffer bounds
			if offset+1+length > len(buffer) {
				fmt.Println("Error: Malformed label in domain name - length exceeds buffer")
				break // Or return an error indication?
			}
			label := string(buffer[offset+1 : offset+length+1])
			labels = append(labels, label)
			offset += length + 1
		}
	}
	return strings.Join(labels, ".")
}

func handleRequest(request DNSRequest) DNSResponse {
	resourceRecords := []DNSResourceRecord{}
	for _, question := range request.Questions {
		resourceRecords = append(resourceRecords, handleQuestion(question))
	}

	var rCode uint8
	if request.Header.OPCODE != 0 {
		rCode = 4 // Not Implemented
	} else {
		rCode = 0 // No Error
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1, // Response
		OPCODE:  request.Header.OPCODE,
		AA:      0,                 // Not authoritative
		TC:      0,                 // Not truncated
		RD:      request.Header.RD, // Copy Recursion Desired from request
		RA:      0,                 // Recursion Available - typically 0 for a basic server like this
		Z:       0,                 // Reserved
		RCODE:   rCode,
		QDCOUNT: request.Header.QDCOUNT,
		ANCOUNT: uint16(len(resourceRecords)), // Number of answers
		NSCOUNT: 0,                            // Typically 0 unless providing authority records
		ARCOUNT: 0,                            // Typically 0 unless providing additional records
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions, // Echo questions back
		ResourceRecords: resourceRecords,
	}
}

func handleForwardRequest(request DNSRequest, udpResolverAddr string) DNSResponse {
	conn, err := net.Dial("udp", udpResolverAddr)
	if err != nil {
		fmt.Println("Failed to dial UDP resolver address:", err)
		// How to return an error response? Need to construct one.
		// For now, return an empty/default response or maybe panic?
		// Let's craft a minimal error response (e.g., SERVFAIL)
		errorHeader := request.Header
		errorHeader.QR = 1    // Response
		errorHeader.RCODE = 2 // SERVFAIL
		errorHeader.ANCOUNT = 0
		errorHeader.NSCOUNT = 0
		errorHeader.ARCOUNT = 0
		return DNSResponse{Header: errorHeader, Questions: request.Questions}
	}
	defer conn.Close()

	// Original code forwarded per question - let's stick to that logic for now
	// although forwarding the whole request might be simpler if upstream supports it.
	combinedResourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, 512) // Buffer for upstream response

	for _, question := range request.Questions {
		// Create a new request for *just this question* to forward
		forwardRequest := DNSRequest{
			// Use a *copy* of the header, but potentially modify parts like ID if needed,
			// though standard forwarders often keep the ID. Set QDCOUNT=1.
			Header:    request.Header,
			Questions: []DNSQuestion{question}, // Only this question
		}
		forwardRequest.Header.QDCOUNT = 1 // Only one question being forwarded

		_, err = conn.Write(forwardRequest.serialize())
		if err != nil {
			fmt.Println("Failed to write resolver request for question", question.Name, ":", err)
			// Skip this question or return error? Let's skip for now.
			continue
		}

		// Should ideally set a Read deadline
		// conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(responseBuffer)
		if err != nil {
			fmt.Println("Failed to read resolver response for question", question.Name, ":", err)
			// Skip this question or return error? Let's skip.
			continue
		}

		// Parse the response from the upstream server for this single question
		resolverResponse := parseResponse(responseBuffer[:n])
		// fmt.Println("Resolver response for", question.Name, ":", resolverResponse)

		// Add the answers from this response to our combined list
		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)

		// We should ideally check the RCODE from the resolverResponse here.
		// If the first response has an error RCODE, maybe use that for the final response?
		// The logic gets complex quickly when combining responses from multiple forwarded questions.
	}

	// Now construct the final response to the original client
	var finalRCode uint8
	// Simple RCODE logic: If original request OPCODE wasn't standard query, return NotImp.
	// Otherwise, return NoError, assuming the forwarding (potentially partially) succeeded.
	// A better approach would check RCODEs from upstream responses.
	if request.Header.OPCODE != 0 {
		finalRCode = 4 // Not Implemented
	} else if len(combinedResourceRecords) == 0 && request.Header.QDCOUNT > 0 {
		// Maybe return NXDOMAIN (3) or NoError (0) if forwarding succeeded but yielded no answers?
		// Let's stick to NoError for simplicity, even if no records found.
		finalRCode = 0 // No Error
	} else {
		finalRCode = 0 // No Error
	}

	// Build the final response header
	responseHeader := DNSHeader{
		ID:      request.Header.ID, // Use the original request ID
		QR:      1,                 // Response
		OPCODE:  request.Header.OPCODE,
		AA:      0,                 // Not authoritative (answers came from upstream)
		TC:      0,                 // Assume not truncated (simplification)
		RD:      request.Header.RD, // Copy RD from request
		RA:      1,                 // Recursion Available (we got answers via recursion/forwarding)
		Z:       0,
		RCODE:   finalRCode,
		QDCOUNT: request.Header.QDCOUNT,               // Original question count
		ANCOUNT: uint16(len(combinedResourceRecords)), // Total answers collected
		NSCOUNT: 0,                                    // Assume no authority records from upstream (simplification)
		ARCOUNT: 0,                                    // Assume no additional records (simplification)
	}

	return DNSResponse{
		Header:          responseHeader,
		Questions:       request.Questions, // Echo original questions
		ResourceRecords: combinedResourceRecords,
	}
}

// handleQuestion provides a hardcoded response for any question.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	rr := DNSResourceRecord{
		Name:     question.Name,
		Type:     1,                  // A Record
		Class:    1,                  // IN Class
		TTL:      60,                 // Time-to-live 60 seconds
		RDLength: 4,                  // Length of IPv4 address
		RData:    []byte{8, 8, 8, 8}, // Hardcoded to 8.8.8.8
	}
	return rr
}

func main() {
	// You can use print statements as follows for debugging, they'll be visible when running tests.
	fmt.Println("Logs from your program will appear here!")

	// Get the resolver address, if specified.
	udpResolver := ""
	args := os.Args
	i := 1
	// Changed variable name
	numArgs := len(args)
	// Use changed variable name
	for i < numArgs {
		// Use changed variable name
		if args[i] == "--resolver" && i < numArgs-1 {
			udpResolver = args[i+1]
			// fmt.Println("Forwarding to:", udpResolver)
			i += 2   // Skip the flag and its value
			continue // Continue checking other args (though none are defined)
		}
		i++
	}

	udpAddr, err := net.ResolveUDPAddr("udp", UDP_ADDRESS)
	if err != nil {
		fmt.Println("Failed to resolve UDP address:", err)
		return // Use os.Exit(1) for clearer failure indication?
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Println("Failed to bind to address:", err)
		return // Use os.Exit(1)?
	}
	defer udpConn.Close()

	buf := make([]byte, 512) // Standard DNS UDP buffer size

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			// Should we continue or break on error? Let's break for simplicity.
			break
		}

		// Received data is binary, converting to string might corrupt it or be unreadable
		// fmt.Printf("Received %d bytes from %s: %s\n", size, source, string(buf[:size]))
		// Better to log hex for debugging binary protocols:
		fmt.Printf("Received %d bytes from %s\n", size, source)

		requestData := buf[:size]
		// Important: Don't convert requestData to string here as done previously. Pass bytes.
		request := parseRequest(requestData)
		fmt.Println("Parsed request header:", request.Header)
		for _, q := range request.Questions {
			fmt.Println("Parsed question:", q)
		}

		var responseBytes []byte                                // Renamed from 'response' to avoid confusion with DNSResponse struct
		if len(udpResolver) > 0 && udpResolver != UDP_ADDRESS { // Check resolver exists and is not self
			fmt.Println("Forwarding request to:", udpResolver)
			responseMessage := handleForwardRequest(request, udpResolver)
			responseBytes = responseMessage.serialize()
		} else {
			fmt.Println("Handling request locally")
			responseMessage := handleRequest(request)
			responseBytes = responseMessage.serialize()
		}

		// fmt.Printf("Sending response (%d bytes) to %s: %x\n", len(responseBytes), source, responseBytes) // Log hex?

		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
			// Continue loop even if sending failed for one client
		}
	}
}
