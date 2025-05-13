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

// Constants
const (
	HEADER_SIZE               uint16 = 12
	UDP_ADDRESS               string = "127.0.0.1:2053"
	defaultBufferSize         int    = 512
	dnsTypeA                  uint16 = 1
	dnsClassIN                uint16 = 1
	RCodeNoError              uint8  = 0
	RCodeFormErr              uint8  = 1
	RCodeServFail             uint8  = 2
	RCodeNxDomain             uint8  = 3
	RCodeNotImplemented       uint8  = 4
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxLabelLength            int    = 63
	maxDomainNameLength       int    = 255
	maxDNSRecursionDepth      int    = 10
	defaultTimeout                   = 2 * time.Second
)

const serverListenAddress = "127.0.0.1:2053"

var hardcodedRData = []byte{8, 8, 8, 8}

var (
	errBufferTooShort = errors.New("buffer too short")
	// errMalformedPacket     = errors.New("malformed packet")
	errPointerOutOfBounds  = errors.New("pointer out of bounds")
	errLabelLengthInvalid  = errors.New("invalid label length")
	errDomainNameTooLong   = errors.New("domain name exceeds max length")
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

func parseHeader(buffer []byte) (DNSHeader, error) {
	if len(buffer) < int(HEADER_SIZE) {
		return DNSHeader{}, fmt.Errorf("%w: need %d bytes for header, got %d", errBufferTooShort, HEADER_SIZE, len(buffer))
	}
	r := bytes.NewReader(buffer[:HEADER_SIZE])
	var header DNSHeader
	var flags1, flags2 uint8

	_ = binary.Read(r, binary.BigEndian, &header.ID)
	_ = binary.Read(r, binary.BigEndian, &flags1)
	_ = binary.Read(r, binary.BigEndian, &flags2)
	_ = binary.Read(r, binary.BigEndian, &header.QDCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ANCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.NSCOUNT)
	_ = binary.Read(r, binary.BigEndian, &header.ARCOUNT)

	header.QR = flags1 >> 7
	header.OPCODE = (flags1 >> 3) & 0x0F
	header.AA = (flags1 >> 2) & 0x01
	header.TC = (flags1 >> 1) & 0x01
	header.RD = flags1 & 0x01
	header.RA = flags2 >> 7
	header.Z = (flags2 >> 4) & 0x07
	header.RCODE = flags2 & 0x0F
	return header, nil
}

func (header *DNSHeader) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)
	flags1 := header.QR<<7 | header.OPCODE<<3 | header.AA<<2 | header.TC<<1 | header.RD
	flags2 := header.RA<<7 | header.Z<<4 | header.RCODE
	for _, val := range []interface{}{
		header.ID, flags1, flags2, header.QDCOUNT, header.ANCOUNT, header.NSCOUNT, header.ARCOUNT,
	} {
		if err := binary.Write(buffer, binary.BigEndian, val); err != nil {
			return nil, fmt.Errorf("binary.Write failed during header serialization: %w", err)
		}
	}
	if buffer.Len() != int(HEADER_SIZE) {
		return nil, fmt.Errorf("internal: header serialization produced %d bytes, expected %d", buffer.Len(), HEADER_SIZE)
	}
	return buffer.Bytes(), nil
}

type DNSQuestion struct {
	Name  string
	Type  uint16
	Class uint16
}

func encodeDomainName(name string) ([]byte, error) {
	if len(name) > maxDomainNameLength && name != "." {
		return nil, fmt.Errorf("%w: '%s' (%d chars)", errDomainNameTooLong, name, len(name))
	}
	if name == "." {
		return []byte{domainNameLabelTerminator}, nil
	}
	buffer := new(bytes.Buffer)
	labels := strings.Split(name, ".")
	for _, label := range labels {
		labelLen := len(label)
		if labelLen == 0 && name != "." {
			continue
		}
		if labelLen > maxLabelLength {
			return nil, fmt.Errorf("%w: label '%s' length %d exceeds %d", errLabelLengthInvalid, label, labelLen, maxLabelLength)
		}
		buffer.WriteByte(byte(labelLen))
		buffer.WriteString(label)
	}
	buffer.WriteByte(domainNameLabelTerminator)
	return buffer.Bytes(), nil
}

func (question *DNSQuestion) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)
	encodedName, err := encodeDomainName(question.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding question name '%s': %w", question.Name, err)
	}
	buffer.Write(encodedName)
	for _, val := range []interface{}{question.Type, question.Class} {
		if err := binary.Write(buffer, binary.BigEndian, val); err != nil {
			return nil, fmt.Errorf("binary.Write failed during question serialization: %w", err)
		}
	}
	return buffer.Bytes(), nil
}

type DNSResourceRecord struct {
	Name     string
	Type     uint16
	Class    uint16
	TTL      uint32
	RDLength uint16
	RData    []byte
}

func (rr *DNSResourceRecord) serialize() ([]byte, error) {
	buffer := new(bytes.Buffer)
	encodedName, err := encodeDomainName(rr.Name)
	if err != nil {
		return nil, fmt.Errorf("encoding RR name '%s': %w", rr.Name, err)
	}
	buffer.Write(encodedName)
	for _, val := range []interface{}{rr.Type, rr.Class, rr.TTL, uint16(len(rr.RData))} {
		if err := binary.Write(buffer, binary.BigEndian, val); err != nil {
			return nil, fmt.Errorf("binary.Write failed during RR fixed part serialization: %w", err)
		}
	}
	buffer.Write(rr.RData)
	return buffer.Bytes(), nil
}

type DNSMessage struct {
	Header      DNSHeader
	Questions   []DNSQuestion
	Answers     []DNSResourceRecord
	Authorities []DNSResourceRecord
	Additionals []DNSResourceRecord
}

func (m *DNSMessage) UnmarshalBinary(data []byte) error {
	var err error
	m.Header, err = parseHeader(data)
	if err != nil {
		return fmt.Errorf("parsing header: %w", err)
	}
	if m.Header.TC == 1 {
		fmt.Println("Warning: Received truncated message (TC flag set in header)")
	}
	reader := bytes.NewReader(data[HEADER_SIZE:])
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

func (m *DNSMessage) MarshalBinary() ([]byte, error) {
	buffer := new(bytes.Buffer)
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
	for i, rr := range m.Answers {
		rrBytes, err := rr.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing answer %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}
	for i, rr := range m.Authorities {
		rrBytes, err := rr.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing authority %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}
	for i, rr := range m.Additionals {
		rrBytes, err := rr.serialize()
		if err != nil {
			return nil, fmt.Errorf("serializing additional %d (%s): %w", i+1, rr.Name, err)
		}
		buffer.Write(rrBytes)
	}
	return buffer.Bytes(), nil
}

func parseQuestions(r *bytes.Reader, fullMessage []byte, numQuestions uint16) ([]DNSQuestion, error) {
	questions := make([]DNSQuestion, 0, numQuestions)
	for i := uint16(0); i < numQuestions; i++ {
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
		if err := binary.Read(r, binary.BigEndian, &qType); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QTYPE for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QTYPE for question %d: %w", i+1, err)
		}
		if err := binary.Read(r, binary.BigEndian, &qClass); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, fmt.Errorf("%w: reading QCLASS for question %d", io.ErrUnexpectedEOF, i+1)
			}
			return nil, fmt.Errorf("reading QCLASS for question %d: %w", i+1, err)
		}
		questions = append(questions, DNSQuestion{Name: domainName, Type: qType, Class: qClass})
	}
	return questions, nil
}

func parseResourceRecords(r *bytes.Reader, fullMessage []byte, numRecords uint16) ([]DNSResourceRecord, error) {
	records := make([]DNSResourceRecord, 0, numRecords)
	for i := uint16(0); i < numRecords; i++ {
		var rrName string
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16
		var rrRData []byte
		var err error
		var n int
		var readErr error

		if r.Len() == 0 && numRecords > 0 {
			fmt.Printf("Warning: Expected %d RRs, but reader empty after %d\n", numRecords, i)
			break
		}
		rrName, err = parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Printf("Warning: EOF while parsing name for RR %d\n", i+1)
				break
			}
			return nil, fmt.Errorf("parsing RR name %d: %w", i+1, err)
		}
		if err = binary.Read(r, binary.BigEndian, &rrType); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrClass); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrTTL); err != nil {
			goto ReadRRError
		}
		if err = binary.Read(r, binary.BigEndian, &rrRDLength); err != nil {
			goto ReadRRError
		}

		if r.Len() < int(rrRDLength) {
			fmt.Printf("Warning: Buffer too short for RDATA (%d bytes) of RR %d ('%s')\n", rrRDLength, i+1, rrName)
			break
		}
		rrRData = make([]byte, rrRDLength)
		n, readErr = r.Read(rrRData)
		if readErr != nil {
			return nil, fmt.Errorf("reading RDATA for RR %d ('%s'): %w", i+1, rrName, readErr)
		}
		if n != int(rrRDLength) {
			return nil, fmt.Errorf("short read for RDATA of RR %d ('%s'): got %d, want %d", i+1, rrName, n, rrRDLength)
		}
		records = append(records, DNSResourceRecord{
			Name: rrName, Type: rrType, Class: rrClass, TTL: rrTTL, RDLength: rrRDLength, RData: rrRData,
		})
		continue
	ReadRRError:
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Printf("Warning: EOF while reading fixed fields for RR %d ('%s')\n", i+1, rrName)
			break
		}
		return nil, fmt.Errorf("reading fixed fields for RR %d ('%s'): %w", i+1, rrName, err)
	}
	return records, nil
}

func parseDomainName(r *bytes.Reader, fullMessage []byte) (string, error) {
	labels := []string{}
	recursionDepth := 0
	for recursionDepth < maxDNSRecursionDepth {
		lengthByte, err := r.ReadByte()
		if err != nil {
			return "", fmt.Errorf("reading label length/pointer: %w", err)
		}
		if lengthByte == domainNameLabelTerminator {
			break
		}
		if lengthByte&domainNamePointerMask == domainNamePointerMask {
			offsetByte2, err := r.ReadByte()
			if err != nil {
				return "", fmt.Errorf("reading second byte of pointer: %w", err)
			}
			pointerVal := int(binary.BigEndian.Uint16([]byte{lengthByte &^ domainNamePointerMask, offsetByte2}))
			if pointerVal >= len(fullMessage) {
				return "", fmt.Errorf("%w: pointer %d exceeds message length %d", errPointerOutOfBounds, pointerVal, len(fullMessage))
			}
			pointerReader := bytes.NewReader(fullMessage[pointerVal:])
			pointedName, err := parseDomainName(pointerReader, fullMessage)
			if err != nil {
				return "", fmt.Errorf("following pointer to offset %d: %w", pointerVal, err)
			}
			labels = append(labels, pointedName)
			goto EndParse
		}
		labelLength := int(lengthByte)
		if labelLength > maxLabelLength {
			return "", fmt.Errorf("%w: label length %d exceeds %d", errLabelLengthInvalid, labelLength, maxLabelLength)
		}
		if r.Len() < labelLength {
			return "", fmt.Errorf("%w: for label of length %d", io.ErrUnexpectedEOF, labelLength)
		}
		labelData := make([]byte, labelLength)
		if _, err := io.ReadFull(r, labelData); err != nil {
			return "", fmt.Errorf("reading label data: %w", err)
		}
		labels = append(labels, string(labelData))
		recursionDepth++
	}
	if recursionDepth >= maxDNSRecursionDepth {
		return "", errMaxRecursionReached
	}
EndParse:
	fullName := strings.Join(labels, ".")
	if len(fullName) > maxDomainNameLength && fullName != "." {
		return "", fmt.Errorf("%w: reconstructed name '%s' (%d chars)", errDomainNameTooLong, fullName, len(fullName))
	}
	if len(labels) == 0 && fullName != "." {
		return ".", nil
	}
	return fullName, nil
}

// buildResponseHeader is a helper to construct a DNSHeader for responses.
func buildResponseHeader(requestHeader DNSHeader, rcode uint8, anCount, nsCount, arCount uint16, aaFlag, raFlag, tcFlag uint8) DNSHeader {
	return DNSHeader{
		ID:      requestHeader.ID,      // Echo the ID from the request
		QR:      1,                     // This is a response
		OPCODE:  requestHeader.OPCODE,  // Echo OPCODE from request
		AA:      aaFlag,                // Authoritative Answer
		TC:      tcFlag,                // Truncated
		RD:      requestHeader.RD,      // Echo Recursion Desired from request
		RA:      raFlag,                // Recursion Available
		Z:       0,                     // Reserved, must be zero
		RCODE:   rcode,                 // Response code
		QDCOUNT: requestHeader.QDCOUNT, // Echo question count from request
		ANCOUNT: anCount,
		NSCOUNT: nsCount,
		ARCOUNT: arCount,
	}
}

func handleRequest(requestMsg DNSMessage) DNSMessage {
	answers := []DNSResourceRecord{}
	for _, q := range requestMsg.Questions {
		// This server only "knows" how to answer A IN queries locally
		if q.Type == dnsTypeA && q.Class == dnsClassIN {
			answers = append(answers, handleQuestion(q)) // handleQuestion creates the actual RR
		}
	}

	var rCode uint8
	// If the request had a non-standard OPCODE, we can't process it.
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery is 0
		rCode = RCodeNotImplemented
	} else {
		// For standard queries, if we have answers, RCode is NoError.
		// If we don't have answers for the specific query types (e.g., AAAA),
		// we still return NoError because this simple server is not authoritative for anything.
		// An authoritative server might return NxDomain if the name doesn't exist.
		rCode = RCodeNoError
	}

	responseHdr := buildResponseHeader(
		requestMsg.Header,
		rCode,
		uint16(len(answers)),
		0, // NSCOUNT for this simple local response
		0, // ARCOUNT for this simple local response
		0, // AA: Not authoritative
		0, // RA: Recursion not available for local handling
		0, // TC: Not truncated
	)

	return DNSMessage{
		Header:    responseHdr,
		Questions: requestMsg.Questions, // Echo questions
		Answers:   answers,
		// Authorities and Additionals are empty for this simple handler
	}
}

func handleForwardRequest(requestMsg DNSMessage, udpResolverAddr string) (DNSMessage, error) {
	conn, err := net.DialTimeout("udp", udpResolverAddr, defaultTimeout)
	if err != nil {
		return DNSMessage{}, fmt.Errorf("dial upstream %s: %w", udpResolverAddr, err)
	}
	defer conn.Close()

	allAnswers := []DNSResourceRecord{}
	allAuthorities := []DNSResourceRecord{}
	allAdditionals := []DNSResourceRecord{}

	var bestRCODE uint8 = RCodeNoError
	var recursionAvailable uint8 = 0
	var authoritativeAnswer uint8 = 0
	var truncationObserved uint8 = 0
	anySuccessfulForward := false

	responseBuffer := make([]byte, defaultBufferSize)

	for _, question := range requestMsg.Questions {
		singleQuestionMsg := DNSMessage{
			Header:    requestMsg.Header,
			Questions: []DNSQuestion{question},
		}
		singleQuestionMsg.Header.QDCOUNT = 1
		singleQuestionMsg.Header.ANCOUNT = 0
		singleQuestionMsg.Header.NSCOUNT = 0
		singleQuestionMsg.Header.ARCOUNT = 0

		reqBytes, err := singleQuestionMsg.MarshalBinary()
		if err != nil {
			fmt.Printf("Error serializing forward request for %s: %v. Skipping.\n", question.Name, err)
			continue
		}

		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set write deadline for %s: %w", question.Name, err)
		}
		if _, err = conn.Write(reqBytes); err != nil {
			return DNSMessage{}, fmt.Errorf("write to upstream for %s: %w", question.Name, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set read deadline for %s: %w", question.Name, err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				fmt.Printf("Timeout reading response for %s from %s. Skipping.\n", question.Name, udpResolverAddr)
				continue
			}
			return DNSMessage{}, fmt.Errorf("read from upstream for %s: %w", question.Name, err)
		}

		var upstreamResponse DNSMessage
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil {
			fmt.Printf("Warning: Failed to unmarshal upstream response for %s: %v. Skipping.\n", question.Name, err)
			if bestRCODE != RCodeServFail {
				bestRCODE = RCodeServFail
			}
			continue
		}

		anySuccessfulForward = true

		currentUpstreamRCODE := upstreamResponse.Header.RCODE
		if currentUpstreamRCODE == RCodeServFail {
			bestRCODE = RCodeServFail
		} else if currentUpstreamRCODE == RCodeFormErr && bestRCODE != RCodeServFail {
			bestRCODE = RCodeFormErr
		} else if currentUpstreamRCODE == RCodeNxDomain && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr {
			bestRCODE = RCodeNxDomain
		} else if currentUpstreamRCODE == RCodeNotImplemented && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr && bestRCODE != RCodeNxDomain {
			bestRCODE = RCodeNotImplemented
		} else if bestRCODE == RCodeNoError {
			bestRCODE = currentUpstreamRCODE
		}

		if len(upstreamResponse.Answers) > 0 && authoritativeAnswer == 0 {
			authoritativeAnswer = upstreamResponse.Header.AA
		}
		if upstreamResponse.Header.RA == 1 {
			recursionAvailable = 1
		}
		if upstreamResponse.Header.TC == 1 {
			truncationObserved = 1
		}

		allAnswers = append(allAnswers, upstreamResponse.Answers...)
		allAuthorities = append(allAuthorities, upstreamResponse.Authorities...)
		allAdditionals = append(allAdditionals, upstreamResponse.Additionals...)
	}

	finalRCode := bestRCODE
	if !anySuccessfulForward && requestMsg.Header.QDCOUNT > 0 {
		finalRCode = RCodeServFail
	}
	if requestMsg.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented
		authoritativeAnswer = 0
		recursionAvailable = 0
	}

	// Use the new helper to build the final response header
	finalHeader := buildResponseHeader(
		requestMsg.Header,
		finalRCode,
		uint16(len(allAnswers)),
		uint16(len(allAuthorities)),
		uint16(len(allAdditionals)),
		authoritativeAnswer,
		recursionAvailable,
		truncationObserved,
	)

	return DNSMessage{
		Header:      finalHeader,
		Questions:   requestMsg.Questions,
		Answers:     allAnswers,
		Authorities: allAuthorities,
		Additionals: allAdditionals,
	}, nil
}

// handleQuestion creates a single DNSResourceRecord for a given question.
// This is a helper for handleRequest.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	return DNSResourceRecord{
		Name:     question.Name,
		Type:     dnsTypeA,
		Class:    dnsClassIN,
		TTL:      defaultTTL,
		RDLength: uint16(len(hardcodedRData)),
		RData:    hardcodedRData,
	}
}

// buildErrorResponse creates a DNSMessage for error conditions.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSMessage {
	if questions == nil {
		questions = []DNSQuestion{}
	}

	// Use the new helper for the header part
	errorHdr := buildResponseHeader(
		requestHeader,
		rcode,
		0, // ANCOUNT
		0, // NSCOUNT
		0, // ARCOUNT
		0, // AA flag
		0, // RA flag
		0, // TC flag
	)
	// Ensure QDCOUNT is correctly set from the passed questions for error responses
	errorHdr.QDCOUNT = uint16(len(questions))

	return DNSMessage{
		Header:    errorHdr,
		Questions: questions, // Echo questions back if available
		// Answers, Authorities, Additionals are empty for error responses
	}
}

func main() {
	fmt.Println("Logs from your program will appear here!")
	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()
	udpAddr, err := net.ResolveUDPAddr("udp", serverListenAddress)
	if err != nil {
		fmt.Printf("Fatal: Resolve UDP address %s: %v\n", serverListenAddress, err)
		os.Exit(1)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Printf("Fatal: Bind to address %s: %v\n", serverListenAddress, err)
		os.Exit(1)
	}
	defer udpConn.Close()
	fmt.Printf("DNS Server listening on %s\n", serverListenAddress)
	if *resolverAddr != "" {
		fmt.Printf("Forwarding enabled to: %s\n", *resolverAddr)
	}

	buf := make([]byte, defaultBufferSize)
	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && !netErr.Temporary() && !netErr.Timeout() {
				fmt.Printf("Fatal error receiving data, terminating: %v\n", err)
				break
			}
			fmt.Printf("Error receiving data: %v\n", err)
			continue
		}
		fmt.Printf("Received %d bytes from %s\n", size, source)
		requestData := buf[:size]

		var requestMsg DNSMessage
		err = requestMsg.UnmarshalBinary(requestData)
		if err != nil {
			fmt.Printf("Error parsing request from %s: %v\n", source, err)
			respHeader := DNSHeader{} // Minimal header for FORMERR
			if len(requestData) >= 2 {
				respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
			}
			// If requestMsg.Header was partially populated, use its OPCODE and RD
			// This helps buildErrorResponse echo them correctly
			if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 {
				respHeader.OPCODE = requestMsg.Header.OPCODE
				respHeader.RD = requestMsg.Header.RD
			}
			// For FORMERR, it's good practice to not echo questions if parsing failed early.
			errorMsg := buildErrorResponse(respHeader, nil, RCodeFormErr)
			responseBytes, serErr := errorMsg.MarshalBinary()
			if serErr != nil {
				fmt.Printf("Error serializing FORMERR response: %v\n", serErr)
			} else {
				if _, writeErr := udpConn.WriteToUDP(responseBytes, source); writeErr != nil {
					fmt.Printf("Failed to send FORMERR response to %s: %v\n", source, writeErr)
				}
			}
			continue
		}

		var responseMsg DNSMessage
		var processingError error
		firstQuestionName := "N/A"
		if len(requestMsg.Questions) > 0 {
			firstQuestionName = requestMsg.Questions[0].Name
		}

		if *resolverAddr != "" && *resolverAddr != serverListenAddress {
			fmt.Printf("Forwarding request (ID: %d) for %s to %s\n", requestMsg.Header.ID, firstQuestionName, *resolverAddr)
			responseMsg, processingError = handleForwardRequest(requestMsg, *resolverAddr)
			if processingError != nil {
				fmt.Printf("Error forwarding request (ID: %d) for %s: %v\n", requestMsg.Header.ID, firstQuestionName, processingError)
				responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail)
			}
		} else {
			fmt.Printf("Handling request (ID: %d) for %s locally\n", requestMsg.Header.ID, firstQuestionName)
			responseMsg = handleRequest(requestMsg)
		}

		responseBytes, err := responseMsg.MarshalBinary()
		if err != nil {
			fmt.Printf("Error serializing response (ID: %d) for %s: %v\n", responseMsg.Header.ID, firstQuestionName, err)
			errorMsg := buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail)
			responseBytes, _ = errorMsg.MarshalBinary()
			if len(responseBytes) > 0 {
				if _, writeErr := udpConn.WriteToUDP(responseBytes, source); writeErr != nil {
					fmt.Printf("Failed to send fallback SERVFAIL response to %s: %v\n", source, writeErr)
				}
			}
			continue
		}

		if _, err = udpConn.WriteToUDP(responseBytes, source); err != nil {
			fmt.Printf("Failed to send response (ID: %d) to %s: %v\n", responseMsg.Header.ID, source, err)
		} else {
			fmt.Printf("Sent response (ID: %d, RCODE: %d, AN: %d) to %s\n", responseMsg.Header.ID, responseMsg.Header.RCODE, responseMsg.Header.ANCOUNT, source)
		}
	}
}
