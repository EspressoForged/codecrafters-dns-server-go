package main

import (
	"bytes"
	"encoding/binary"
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
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		offset += length + 5 // name + terminator + type + class
	}

	for i := uint16(0); i < numResourceRecords; i++ {
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		resourceRecord := DNSResourceRecord{Name: "", Type: 0, Class: 0, TTL: 0, RDLength: 0, RData: []byte{}}
		resourceRecord.Name = parseDomainName(buffer[offset:offset+length+1], buffer)
		offset += length + 1 // name + terminator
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
		length := uint16(bytes.Index(buffer[offset:], []byte{domainNameLabelTerminator}))
		domainName := parseDomainName(buffer[offset:offset+length+1], buffer)
		// Use constants for Type and Class
		question := DNSQuestion{Name: domainName, Type: dnsTypeA, Class: dnsClassIN}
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
			endOfPointedName := bytes.Index(source[ptr:], []byte{domainNameLabelTerminator}) // Use constant
			if endOfPointedName == -1 {
				fmt.Println("Error: Could not find null terminator for pointed domain name")
				break
			}
			labels = append(labels, parseDomainName(source[ptr:ptr+endOfPointedName+1], source))
			offset += 2
			break
		} else {
			// Handle labels
			length := int(buffer[offset])
			if offset+1+length > len(buffer) {
				fmt.Println("Error: Malformed label in domain name - length exceeds buffer")
				break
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
		// Only answer questions we know how to handle (A IN)
		if question.Type == dnsTypeA && question.Class == dnsClassIN {
			resourceRecords = append(resourceRecords, handleQuestion(question))
		}
		// Implicitly ignore other question types
	}

	var rCode uint8
	if request.Header.OPCODE != 0 { // Check if Standard Query
		rCode = RCodeNotImplemented // Use constant
	} else {
		// Basic logic: If we didn't produce any answers for a standard query,
		// maybe it should be NXDOMAIN? For now, stick to NoError.
		// A real server would need more sophisticated RCODE logic.
		rCode = RCodeNoError // Use constant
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
		RCODE:   rCode, // Use calculated RCode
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

func handleForwardRequest(request DNSRequest, udpResolverAddr string) DNSResponse {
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

		n, err := conn.Read(responseBuffer)
		if err != nil {
			fmt.Println("Failed to read resolver response for question", question.Name, ":", err)
			continue
		}

		resolverResponse := parseResponse(responseBuffer[:n])
		combinedResourceRecords = append(combinedResourceRecords, resolverResponse.ResourceRecords...)
	}

	var finalRCode uint8
	if request.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented // Use constant
	} else {
		// Simplified RCODE logic: Assume NoError if standard query, even if no records found
		// A better implementation would check upstream RCODEs or return NXDOMAIN if appropriate
		finalRCode = RCodeNoError // Use constant
	}

	responseHeader := DNSHeader{
		ID:      request.Header.ID,
		QR:      1,
		OPCODE:  request.Header.OPCODE,
		AA:      0,
		TC:      0,
		RD:      request.Header.RD,
		RA:      1,
		Z:       0,
		RCODE:   finalRCode, // Use calculated RCode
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

	udpResolver := ""
	args := os.Args
	i := 1
	numArgs := len(args)
	for i < numArgs {
		if args[i] == "--resolver" && i < numArgs-1 {
			udpResolver = args[i+1]
			i += 2
			continue
		}
		i++
	}

	udpAddr, err := net.ResolveUDPAddr("udp", UDP_ADDRESS)
	if err != nil {
		fmt.Println("Failed to resolve UDP address:", err)
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Println("Failed to bind to address:", err)
		return
	}
	defer udpConn.Close()

	buf := make([]byte, defaultBufferSize) // Use constant

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			break
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)

		requestData := buf[:size]
		request := parseRequest(requestData)
		fmt.Println("Parsed request header:", request.Header)
		for _, q := range request.Questions {
			fmt.Println("Parsed question:", q)
		}

		var responseBytes []byte
		if len(udpResolver) > 0 && udpResolver != UDP_ADDRESS {
			fmt.Println("Forwarding request to:", udpResolver)
			responseMessage := handleForwardRequest(request, udpResolver)
			responseBytes = responseMessage.serialize()
		} else {
			fmt.Println("Handling request locally")
			responseMessage := handleRequest(request)
			responseBytes = responseMessage.serialize()
		}

		_, err = udpConn.WriteToUDP(responseBytes, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
