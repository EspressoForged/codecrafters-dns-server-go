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
	RCodeNxDomain             uint8  = 3 // Name Error
	RCodeNotImplemented       uint8  = 4
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxLabelLength            int    = 63
	maxDomainNameLength       int    = 255
	maxDNSRecursionDepth      int    = 10
	defaultTimeout                   = 2 * time.Second
)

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
		var rrType, rrClass uint16
		var rrTTL uint32
		var rrRDLength uint16
		var rrRData []byte
		var n int
		var readErr error

		if r.Len() == 0 && numRecords > 0 {
			fmt.Printf("Warning: Expected %d RRs, but reader empty after %d\n", numRecords, i)
			break
		}
		name, err := parseDomainName(r, fullMessage)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Printf("Warning: EOF while parsing name for RR %d\n", i+1)
				break
			}
			return nil, fmt.Errorf("parsing RR name %d: %w", i+1, err)
		}
		if err = binary.Read(r, binary.BigEndian, &rrType); err != nil {
			goto ReadErr
		}
		if err = binary.Read(r, binary.BigEndian, &rrClass); err != nil {
			goto ReadErr
		}
		if err = binary.Read(r, binary.BigEndian, &rrTTL); err != nil {
			goto ReadErr
		}
		if err = binary.Read(r, binary.BigEndian, &rrRDLength); err != nil {
			goto ReadErr
		}

		if r.Len() < int(rrRDLength) {
			fmt.Printf("Warning: Buffer too short for RDATA (%d bytes) of RR %d\n", rrRDLength, i+1)
			break
		}
		rrRData = make([]byte, rrRDLength)
		n, readErr = r.Read(rrRData)
		if readErr != nil {
			return nil, fmt.Errorf("reading RDATA for RR %d: %w", i+1, readErr)
		}
		if n != int(rrRDLength) {
			return nil, fmt.Errorf("short read for RDATA of RR %d: got %d, want %d", i+1, n, rrRDLength)
		}
		records = append(records, DNSResourceRecord{
			Name: name, Type: rrType, Class: rrClass, TTL: rrTTL, RDLength: rrRDLength, RData: rrRData,
		})
		continue
	ReadErr:
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			fmt.Printf("Warning: EOF while reading fixed fields for RR %d\n", i+1)
			break
		}
		return nil, fmt.Errorf("reading fixed fields for RR %d: %w", i+1, err)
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

func handleRequest(requestMsg DNSMessage) DNSMessage {
	answers := []DNSResourceRecord{}
	for _, q := range requestMsg.Questions {
		if q.Type == dnsTypeA && q.Class == dnsClassIN {
			answers = append(answers, DNSResourceRecord{
				Name: q.Name, Type: dnsTypeA, Class: dnsClassIN, TTL: defaultTTL,
				RDLength: uint16(len(hardcodedRData)), RData: hardcodedRData,
			})
		}
	}
	rCode := RCodeNoError
	if requestMsg.Header.OPCODE != 0 {
		rCode = RCodeNotImplemented
	}
	return DNSMessage{
		Header: DNSHeader{
			ID: requestMsg.Header.ID, QR: 1, OPCODE: requestMsg.Header.OPCODE,
			AA: 0, TC: 0, RD: requestMsg.Header.RD, RA: 0, Z: 0, RCODE: rCode,
			QDCOUNT: uint16(len(requestMsg.Questions)), ANCOUNT: uint16(len(answers)),
			NSCOUNT: 0, ARCOUNT: 0,
		},
		Questions: requestMsg.Questions, Answers: answers,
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

	// Track the "most severe" RCODE encountered and other relevant header flags from upstream.
	var bestRCODE uint8 = RCodeNoError // Start with NoError
	var recursionAvailable uint8 = 0   // Assume not available unless upstream says so
	var authoritativeAnswer uint8 = 0  // Assume not authoritative
	var truncationObserved uint8 = 0   // Assume not truncated

	anySuccessfulForward := false // Track if at least one question was successfully forwarded and parsed

	responseBuffer := make([]byte, defaultBufferSize)

	for _, question := range requestMsg.Questions {
		singleQuestionMsg := DNSMessage{
			Header:    requestMsg.Header, // Use original request ID, RD bit, etc.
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
			// This is a connection-level error, probably best to fail the whole forward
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
				// If this is the only question, or all timeout, bestRCODE might become ServFail later
				continue
			}
			return DNSMessage{}, fmt.Errorf("read from upstream for %s: %w", question.Name, err)
		}

		var upstreamResponse DNSMessage
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil {
			fmt.Printf("Warning: Failed to unmarshal upstream response for %s: %v. Skipping.\n", question.Name, err)
			// If unmarshal fails, it's like a SERVFAIL for this question's resolution
			if bestRCODE != RCodeServFail { // Prioritize SERVFAIL
				bestRCODE = RCodeServFail
			}
			continue
		}

		anySuccessfulForward = true // At least one response received and parsed

		// Update best RCODE based on priority: SERVFAIL > FORMERR > NXDOMAIN > NOTIMP > NOERROR
		if upstreamResponse.Header.RCODE == RCodeServFail {
			bestRCODE = RCodeServFail
		} else if upstreamResponse.Header.RCODE == RCodeFormErr && bestRCODE != RCodeServFail {
			bestRCODE = RCodeFormErr
		} else if upstreamResponse.Header.RCODE == RCodeNxDomain && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr {
			bestRCODE = RCodeNxDomain
		} else if upstreamResponse.Header.RCODE == RCodeNotImplemented && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr && bestRCODE != RCodeNxDomain {
			bestRCODE = RCodeNotImplemented
		} else if bestRCODE == RCodeNoError { // Only adopt NoError if current bestRCODE is also NoError
			bestRCODE = upstreamResponse.Header.RCODE // This might be NoError or something else for a specific question
		}

		// If this response is authoritative, our aggregated response can reflect that (if no other non-auth response seen)
		// A more complex logic could be: if ANY answer is authoritative, set AA. Or only if ALL are.
		// For simplicity, let's take AA from the first response that provides answers if it's authoritative.
		if len(upstreamResponse.Answers) > 0 && authoritativeAnswer == 0 {
			authoritativeAnswer = upstreamResponse.Header.AA
		}
		// RA: if any upstream says recursion is available, we say it is.
		if upstreamResponse.Header.RA == 1 {
			recursionAvailable = 1
		}
		// TC: if any upstream says truncated, we say truncated.
		if upstreamResponse.Header.TC == 1 {
			truncationObserved = 1
		}

		allAnswers = append(allAnswers, upstreamResponse.Answers...)
		allAuthorities = append(allAuthorities, upstreamResponse.Authorities...)
		allAdditionals = append(allAdditionals, upstreamResponse.Additionals...)
	}

	// Final RCODE determination
	finalRCode := bestRCODE
	if !anySuccessfulForward && requestMsg.Header.QDCOUNT > 0 {
		// No question could be successfully forwarded (all timed out, parse errors, etc.)
		finalRCode = RCodeServFail
	}

	// Override RCODE if original request was non-standard query
	if requestMsg.Header.OPCODE != 0 {
		finalRCode = RCodeNotImplemented
		authoritativeAnswer = 0 // Non-standard queries are not authoritative by this server
		recursionAvailable = 0  // And we don't offer recursion for them
	}

	return DNSMessage{
		Header: DNSHeader{
			ID: requestMsg.Header.ID, QR: 1, OPCODE: requestMsg.Header.OPCODE,
			AA: authoritativeAnswer, TC: truncationObserved, RD: requestMsg.Header.RD,
			RA: recursionAvailable, Z: 0, RCODE: finalRCode,
			QDCOUNT: uint16(len(requestMsg.Questions)), ANCOUNT: uint16(len(allAnswers)),
			NSCOUNT: uint16(len(allAuthorities)), ARCOUNT: uint16(len(allAdditionals)),
		},
		Questions:   requestMsg.Questions,
		Answers:     allAnswers,
		Authorities: allAuthorities,
		Additionals: allAdditionals,
	}, nil
}

func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSMessage {
	if questions == nil {
		questions = []DNSQuestion{}
	}
	return DNSMessage{
		Header: DNSHeader{
			ID: requestHeader.ID, QR: 1, OPCODE: requestHeader.OPCODE,
			AA: 0, TC: 0, RD: requestHeader.RD, RA: 0, Z: 0, RCODE: rcode,
			QDCOUNT: uint16(len(questions)), ANCOUNT: 0, NSCOUNT: 0, ARCOUNT: 0,
		},
		Questions: questions,
	}
}

func main() {
	fmt.Println("Logs from your program will appear here!")
	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()
	udpAddr, err := net.ResolveUDPAddr("udp", UDP_ADDRESS)
	if err != nil {
		fmt.Printf("Fatal: Resolve UDP address %s: %v\n", UDP_ADDRESS, err)
		os.Exit(1)
	}
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Printf("Fatal: Bind to address %s: %v\n", UDP_ADDRESS, err)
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
			// Check for specific network errors if needed to decide whether to break or continue
			// For example, errors indicating the listener is closed should break.
			// Most other errors (e.g., from client disconnects) can be logged and continued.
			if netErr, ok := err.(net.Error); ok && !netErr.Temporary() && !netErr.Timeout() {
				fmt.Printf("Fatal error receiving data, terminating: %v\n", err)
				break // Break on non-temporary, non-timeout errors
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
			respHeader := DNSHeader{}
			if len(requestData) >= 2 {
				respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
			}
			// Provide original request opcode and RD bit if available from partial header parse attempt
			if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 { // if header was partially parsed by UnmarshalBinary
				respHeader.OPCODE = requestMsg.Header.OPCODE
				respHeader.RD = requestMsg.Header.RD
			}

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

		if *resolverAddr != "" && *resolverAddr != UDP_ADDRESS {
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
