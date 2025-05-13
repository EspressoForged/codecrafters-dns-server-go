package main

import (
	"fmt"
	"net"
	"time"
	// No direct dependency on "bytes" or "encoding/binary" here,
	// as message manipulation is done via DNSMessage methods.
)

// handleRequest processes a DNS request locally.
// Currently, it only provides a hardcoded A record response.
func handleRequest(requestMsg DNSMessage) DNSMessage { // Types from types.go
	answers := []DNSResourceRecord{} // Type from types.go
	for _, q := range requestMsg.Questions {
		if q.Type == dnsTypeA && q.Class == dnsClassIN { // Constants from constants.go
			answers = append(answers, handleQuestion(q)) // Helper function in this file
		}
	}

	var rCode uint8
	if requestMsg.Header.OPCODE != 0 { // Not a standard query (OpCodeQuery is 0)
		rCode = RCodeNotImplemented // Constant from constants.go
	} else {
		rCode = RCodeNoError // Constant from constants.go
	}

	responseHdr := buildResponseHeader( // Helper function in this file
		requestMsg.Header,
		rCode,
		uint16(len(answers)), // ANCOUNT
		0,                    // NSCOUNT
		0,                    // ARCOUNT
		0,                    // AA: Not authoritative for this simple handler
		0,                    // RA: Recursion not available for local handling
		0,                    // TC: Not truncated
	)

	return DNSMessage{ // Type from types.go
		Header:    responseHdr,
		Questions: requestMsg.Questions, // Echo questions
		Answers:   answers,
		// Authorities and Additionals are empty for this simple handler
	}
}

// handleForwardRequest forwards a DNS request to an upstream resolver.
func handleForwardRequest(requestMsg DNSMessage, upstreamResolverAddr string) (DNSMessage, error) { // Types from types.go
	conn, err := net.DialTimeout("udp", upstreamResolverAddr, defaultTimeout) // Constant from constants.go
	if err != nil {
		return DNSMessage{}, fmt.Errorf("dial upstream %s: %w", upstreamResolverAddr, err)
	}
	defer conn.Close()

	allAnswers := []DNSResourceRecord{}     // Type from types.go
	allAuthorities := []DNSResourceRecord{} // Type from types.go
	allAdditionals := []DNSResourceRecord{} // Type from types.go

	var bestRCODE uint8 = RCodeNoError // Constant from constants.go
	var recursionAvailable uint8 = 0
	var authoritativeAnswer uint8 = 0
	var truncationObserved uint8 = 0
	anySuccessfulForward := false

	responseBuffer := make([]byte, defaultBufferSize) // Constant from constants.go

	for _, question := range requestMsg.Questions {
		// Create a new DNSMessage for the single question to forward
		singleQuestionMsg := DNSMessage{ // Type from types.go
			Header:    requestMsg.Header,       // Copy original header (ID, RD, OPCODE)
			Questions: []DNSQuestion{question}, // Type from types.go
		}
		// Set counts for the single question request
		singleQuestionMsg.Header.QDCOUNT = 1
		singleQuestionMsg.Header.ANCOUNT = 0
		singleQuestionMsg.Header.NSCOUNT = 0
		singleQuestionMsg.Header.ARCOUNT = 0

		reqBytes, err := singleQuestionMsg.MarshalBinary() // Method from marshalling.go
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
				fmt.Printf("Timeout reading response for %s from %s. Skipping.\n", question.Name, upstreamResolverAddr)
				continue
			}
			return DNSMessage{}, fmt.Errorf("read from upstream for %s: %w", question.Name, err)
		}

		var upstreamResponse DNSMessage                                              // Type from types.go
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil { // Method from marshalling.go
			fmt.Printf("Warning: Failed to unmarshal upstream response for %s: %v. Skipping.\n", question.Name, err)
			if bestRCODE != RCodeServFail { // Prioritize SERVFAIL
				bestRCODE = RCodeServFail
			}
			continue
		}

		anySuccessfulForward = true

		// Consolidate RCODE logic
		currentUpstreamRCODE := upstreamResponse.Header.RCODE
		if currentUpstreamRCODE == RCodeServFail {
			bestRCODE = RCodeServFail
		} else if currentUpstreamRCODE == RCodeFormErr && bestRCODE != RCodeServFail {
			bestRCODE = RCodeFormErr
		} else if currentUpstreamRCODE == RCodeNxDomain && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr {
			bestRCODE = RCodeNxDomain
		} else if currentUpstreamRCODE == RCodeNotImplemented && bestRCODE != RCodeServFail && bestRCODE != RCodeFormErr && bestRCODE != RCodeNxDomain {
			bestRCODE = RCodeNotImplemented
		} else if bestRCODE == RCodeNoError { // Only adopt a new RCODE if current is NoError, or new one is more severe
			bestRCODE = currentUpstreamRCODE
		}

		// Consolidate header flags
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
		finalRCode = RCodeServFail // If no question got a successful forward, it's a server failure from our end.
	}

	// If the original request was not a standard query, the response should be NotImp.
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery is 0
		finalRCode = RCodeNotImplemented
		authoritativeAnswer = 0 // Cannot be authoritative for non-standard queries
		recursionAvailable = 0  // Recursion not applicable
	}

	finalHeader := buildResponseHeader( // Helper function in this file
		requestMsg.Header,
		finalRCode,
		uint16(len(allAnswers)),
		uint16(len(allAuthorities)),
		uint16(len(allAdditionals)),
		authoritativeAnswer,
		recursionAvailable,
		truncationObserved,
	)

	return DNSMessage{ // Type from types.go
		Header:      finalHeader,
		Questions:   requestMsg.Questions, // Echo original questions
		Answers:     allAnswers,
		Authorities: allAuthorities,
		Additionals: allAdditionals,
	}, nil
}

// handleQuestion creates a single DNSResourceRecord for a given A IN question.
// This is a helper for handleRequest.
func handleQuestion(question DNSQuestion) DNSResourceRecord { // Types from types.go
	return DNSResourceRecord{ // Type from types.go
		Name:     question.Name,
		Type:     dnsTypeA,                    // Constant from constants.go
		Class:    dnsClassIN,                  // Constant from constants.go
		TTL:      defaultTTL,                  // Constant from constants.go
		RDLength: uint16(len(hardcodedRData)), // Global var from constants.go
		RData:    hardcodedRData,              // Global var from constants.go
	}
}

// buildResponseHeader is a helper to construct a DNSHeader for responses.
func buildResponseHeader(requestHeader DNSHeader, rcode uint8, anCount, nsCount, arCount uint16, aaFlag, raFlag, tcFlag uint8) DNSHeader { // Types from types.go
	return DNSHeader{ // Type from types.go
		ID:      requestHeader.ID,
		QR:      1, // This is a response
		OPCODE:  requestHeader.OPCODE,
		AA:      aaFlag,
		TC:      tcFlag,
		RD:      requestHeader.RD, // Echo RD from request
		RA:      raFlag,
		Z:       0, // Must be zero
		RCODE:   rcode,
		QDCOUNT: requestHeader.QDCOUNT, // Echo QDCOUNT from request
		ANCOUNT: anCount,
		NSCOUNT: nsCount,
		ARCOUNT: arCount,
	}
}

// buildErrorResponse creates a DNSMessage for error conditions.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSMessage { // Types from types.go
	if questions == nil {
		questions = []DNSQuestion{} // Type from types.go
	}

	errorHdr := buildResponseHeader( // Helper function in this file
		requestHeader,
		rcode,
		0, // ANCOUNT
		0, // NSCOUNT
		0, // ARCOUNT
		0, // AA flag
		0, // RA flag
		0, // TC flag
	)
	// Ensure QDCOUNT is correctly set from the passed questions for error responses,
	// even if the original requestHeader had a different QDCOUNT (e.g., if parsing questions failed).
	errorHdr.QDCOUNT = uint16(len(questions))

	return DNSMessage{ // Type from types.go
		Header:    errorHdr,
		Questions: questions, // Echo questions back if available
		// Answers, Authorities, Additionals are empty for error responses
	}
}
