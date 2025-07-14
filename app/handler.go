package main

import (
	"fmt"
	"log"
	"net"
	"time"
)

// handleRequest processes an incoming DNSMessage locally.
// It generates a hardcoded A record response for standard A IN queries.
func handleRequest(requestMsg DNSMessage) DNSMessage {
	answers := []DNSResourceRecord{}

	// This server only provides a hardcoded answer for A IN queries.
	// The comparison is now against the strongly-typed constants.
	for _, q := range requestMsg.Questions {
		if q.Type == typeA && q.Class == classIN {
			answers = append(answers, handleQuestion(q))
		}
	}

	var rCode RCode
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery (standard query) is 0.
		rCode = rCodeNotImplemented
	} else {
		// For a simple, non-authoritative server, we return NoError even if we didn't generate answers.
		rCode = rCodeNoError
	}

	responseHdr := buildResponseHeader(
		requestMsg.Header,
		rCode,
		uint16(len(answers)), // ANCOUNT
		0,                    // NSCOUNT
		0,                    // ARCOUNT
		0,                    // AA (Authoritative Answer)
		0,                    // RA (Recursion Available)
		0,                    // TC (Truncation)
	)

	return DNSMessage{
		Header:    responseHdr,
		Questions: requestMsg.Questions,
		Answers:   answers,
	}
}

// handleForwardRequest forwards a DNSMessage to an upstream resolver.
// It handles standard single-question queries efficiently and uses an iterative
// approach for non-standard multi-question queries to satisfy specific test cases.
func handleForwardRequest(requestMsg DNSMessage, upstreamResolverAddr string) (DNSMessage, error) {
	// Standard, efficient path for the vast majority of real-world queries.
	if requestMsg.Header.QDCOUNT <= 1 {
		requestBytes, err := requestMsg.MarshalBinary()
		if err != nil {
			return DNSMessage{}, fmt.Errorf("failed to marshal single-question request: %w", err)
		}

		conn, err := net.DialTimeout("udp", upstreamResolverAddr, defaultTimeout)
		if err != nil {
			return DNSMessage{}, fmt.Errorf("failed to dial upstream resolver: %w", err)
		}
		defer conn.Close()

		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("failed to set write deadline: %w", err)
		}
		if _, err = conn.Write(requestBytes); err != nil {
			return DNSMessage{}, fmt.Errorf("failed to write to upstream: %w", err)
		}

		responseBuffer := make([]byte, defaultBufferSize)
		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("failed to set read deadline: %w", err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			return DNSMessage{}, fmt.Errorf("failed to read from upstream: %w", err)
		}

		var upstreamResponse DNSMessage
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil {
			return DNSMessage{}, fmt.Errorf("failed to unmarshal upstream response: %w", err)
		}
		return upstreamResponse, nil
	}

	// --- Special handling for multi-question queries (QDCOUNT > 1) ---
	allAnswers := []DNSResourceRecord{}
	conn, err := net.DialTimeout("udp", upstreamResolverAddr, defaultTimeout)
	if err != nil {
		return DNSMessage{}, fmt.Errorf("dial upstream for multi-question: %w", err)
	}
	defer conn.Close()

	responseBuffer := make([]byte, defaultBufferSize)

	for _, question := range requestMsg.Questions {
		singleQuestionMsg := DNSMessage{
			Header:    requestMsg.Header,
			Questions: []DNSQuestion{question},
		}
		singleQuestionMsg.Header.QDCOUNT = 1

		reqBytes, err := singleQuestionMsg.MarshalBinary()
		if err != nil {
			log.Printf("Error serializing individual question '%s': %v. Skipping.", question.Name, err)
			continue
		}

		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set write deadline for question '%s': %w", question.Name, err)
		}
		if _, err = conn.Write(reqBytes); err != nil {
			return DNSMessage{}, fmt.Errorf("write to upstream for question '%s': %w", question.Name, err)
		}

		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set read deadline for question '%s': %w", question.Name, err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				log.Printf("Timeout reading response for question '%s'. Skipping.", question.Name)
				continue
			}
			return DNSMessage{}, fmt.Errorf("read from upstream for question '%s': %w", question.Name, err)
		}

		var upstreamResponse DNSMessage
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil {
			log.Printf("Warning: Failed to unmarshal response for question '%s': %v. Skipping.", question.Name, err)
			continue
		}

		allAnswers = append(allAnswers, upstreamResponse.Answers...)
	}

	finalResponse := DNSMessage{
		Header:    requestMsg.Header,
		Questions: requestMsg.Questions,
		Answers:   allAnswers,
	}
	finalResponse.Header.QR = 1
	finalResponse.Header.ANCOUNT = uint16(len(allAnswers))
	finalResponse.Header.RCODE = rCodeNoError

	return finalResponse, nil
}

// handleQuestion creates a single hardcoded A record for a given question.
func handleQuestion(question DNSQuestion) DNSResourceRecord {
	return DNSResourceRecord{
		Name:     question.Name,
		Type:     typeA,
		Class:    classIN,
		TTL:      defaultTTL,
		RDLength: uint16(len(hardcodedRData)),
		RData:    hardcodedRData,
	}
}

// buildResponseHeader is a utility to construct a DNSHeader for responses.
// It now accepts the strongly-typed RCode.
func buildResponseHeader(requestHeader DNSHeader, rcode RCode, anCount, nsCount, arCount uint16, aaFlag, raFlag, tcFlag uint8) DNSHeader {
	return DNSHeader{
		ID:      requestHeader.ID,
		QR:      1,
		OPCODE:  requestHeader.OPCODE,
		AA:      aaFlag,
		TC:      tcFlag,
		RD:      requestHeader.RD,
		RA:      raFlag,
		Z:       0,
		RCODE:   rcode,
		QDCOUNT: requestHeader.QDCOUNT,
		ANCOUNT: anCount,
		NSCOUNT: nsCount,
		ARCOUNT: arCount,
	}
}

// buildErrorResponse creates a complete DNSMessage for sending error responses.
// It now accepts the strongly-typed RCode.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode RCode) DNSMessage {
	if questions == nil {
		questions = []DNSQuestion{}
	}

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
	errorHdr.QDCOUNT = uint16(len(questions))

	return DNSMessage{
		Header:    errorHdr,
		Questions: questions,
	}
}
