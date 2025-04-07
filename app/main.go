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
		domain_name := parseDomainName(buffer[offset:offset+length+1], buffer)
		question := DNSQuestion{Name: domain_name, Type: 1, Class: 1}
		questions = append(questions, question)
		offset += length + 5
	}
	return questions
}

func parseDomainName(buffer []byte, source []byte) string {
	offset := 0
	labels := []string{}
	for {
		if buffer[offset] == 0 {
			break
		}
		if buffer[offset]&0xC0 == 0xC0 {
			ptr := int(binary.BigEndian.Uint16(buffer[offset:offset+2]) << 2 >> 2)
			length := bytes.Index(source[ptr:], []byte{0})
			labels = append(labels, parseDomainName(source[ptr:ptr+length+1], source))
			offset += 2
			continue
		}
		length := int(buffer[offset])
		label := string(buffer[offset+1 : offset+length+1])
		labels = append(labels, label)
		offset += length + 1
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
		rCode = 4
	} else {
		rCode = 0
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
		ANCOUNT: uint16(len(resourceRecords)), // request.Header.QDCOUNT?
		NSCOUNT: request.Header.NSCOUNT,
		ARCOUNT: request.Header.ARCOUNT,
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
	}
	defer conn.Close()

	resourceRecords := []DNSResourceRecord{}
	responseBuffer := make([]byte, 512)
	for _, question := range request.Questions {
		forwardRequest := DNSRequest{
			Header:    request.Header,
			Questions: []DNSQuestion{question},
		}
		forwardRequest.Header.QDCOUNT = 1
		_, err = conn.Write(forwardRequest.serialize())
		if err != nil {
			fmt.Println("Failed to write resolver request:", err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			fmt.Println("Failed to read resolver response:", err)
		}
		resolverResponse := parseResponse(responseBuffer[:n])
		// fmt.Println("Resolver response:", resolverResponse)
		resourceRecords = append(resourceRecords, resolverResponse.ResourceRecords...)
	}
	var rCode uint8
	if request.Header.OPCODE != 0 {
		rCode = 4
	} else {
		rCode = 0
	}

	response := DNSResponse{
		Header:          request.Header,
		Questions:       request.Questions,
		ResourceRecords: resourceRecords,
	}
	response.Header.QR = 1
	response.Header.RCODE = rCode
	response.Header.ANCOUNT = uint16(len(response.ResourceRecords))
	return response
}

func handleQuestion(question DNSQuestion) DNSResourceRecord {
	rr := DNSResourceRecord{
		Name:     question.Name,
		Type:     1,
		Class:    1,
		TTL:      0,
		RDLength: 4,
		RData:    []byte{0x08, 0x08, 0x08, 0x08},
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
	num_args := len(args)
	for i < num_args {
		if args[i] == "--resolver" && i < num_args-1 {
			udpResolver = args[i+1]
			// fmt.Println("Forwarding to:", udpResolver)
			break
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

	buf := make([]byte, 512)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			break
		}

		receivedData := string(buf[:size])
		fmt.Printf("Received %d bytes from %s: %s\n", size, source, receivedData)

		request := parseRequest([]byte(receivedData))
		fmt.Println("request:", request)
		var response []byte
		if len(udpResolver) > 0 && udpResolver != UDP_ADDRESS {
			responseMessage := handleForwardRequest(request, udpResolver)
			response = responseMessage.serialize()
		} else {
			responseMessage := handleRequest(request)
			response = responseMessage.serialize()
		}

		_, err = udpConn.WriteToUDP(response, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
