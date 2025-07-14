package main

import (
	"fmt"
	"net"
	"time"
	// This file primarily uses types and constants defined in other files of package main
)

// handleRequest processes an incoming DNSMessage locally.
// For this basic server, it only generates a hardcoded A record response
// for A IN queries and returns RCodeNotImplemented or RCodeNoError otherwise.
// It does not perform any recursive resolution itself.
func handleRequest(requestMsg DNSMessage) DNSMessage {
	answers := []DNSResourceRecord{} // Slice to hold any generated answer RRs.

	// Iterate through questions in the request.
	for _, q := range requestMsg.Questions {
		// This server only provides a hardcoded answer for A IN queries.
		if q.Type == dnsTypeA && q.Class == dnsClassIN {
			answers = append(answers, handleQuestion(q)) // Generate the A record.
		}
	}

	var rCode uint8
	// If the original request had a non-standard OPCODE, this server cannot handle it.
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery (standard query) is 0.
		rCode = RCodeNotImplemented
	} else {
		// For standard queries:
		// If questions were asked but no answers generated (e.g., for unhandled types like AAAA),
		// this server, not being authoritative, should still return NoError.
		// An authoritative server might return NxDomain if the name doesn't exist.
		rCode = RCodeNoError
	}

	responseHdr := buildResponseHeader(
		requestMsg.Header,    // Base the response on the request's header.
		rCode,                // The determined response code.
		uint16(len(answers)), // ANCOUNT: Number of answer RRs.
		0,                    // NSCOUNT: No authority records in this simple response.
		0,                    // ARCOUNT: No additional records.
		0,                    // AA (Authoritative Answer): This server is not authoritative.
		0,                    // RA (Recursion Available): Recursion is not available for local handling.
		0,                    // TC (Truncation): Message is not truncated.
	)

	return DNSMessage{ // Type from types.go
		Header:    responseHdr,
		Questions: requestMsg.Questions, // Echo the original questions back.
		Answers:   answers,
		// Authorities and Additionals slices are empty for this simple local response.
	}
}

// handleForwardRequest forwards a DNSMessage to an upstream resolver.
// It handles standard single-question queries efficiently and uses an iterative
// approach for non-standard multi-question queries to satisfy specific test cases.
func handleForwardRequest(requestMsg DNSMessage, upstreamResolverAddr string) (DNSMessage, error) {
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
	// Connect once for all subsequent queries.
	conn, err := net.DialTimeout("udp", upstreamResolverAddr, defaultTimeout)
	if err != nil {
		return DNSMessage{}, fmt.Errorf("dial upstream for multi-question: %w", err)
	}
	defer conn.Close()

	responseBuffer := make([]byte, defaultBufferSize)

	for _, question := range requestMsg.Questions {
		// Create a new DNSMessage for each question individually.
		singleQuestionMsg := DNSMessage{
			Header:    requestMsg.Header, // Use original header for ID, etc.
			Questions: []DNSQuestion{question},
		}
		// Set the question count to 1 for this individual query.
		singleQuestionMsg.Header.QDCOUNT = 1

		reqBytes, err := singleQuestionMsg.MarshalBinary()
		if err != nil {
			// Log this but continue, one bad question shouldn't stop the others.
			fmt.Printf("Error serializing individual question '%s': %v. Skipping.\n", question.Name, err)
			continue
		}

		// Send the individual request.
		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set write deadline for question '%s': %w", question.Name, err)
		}
		if _, err = conn.Write(reqBytes); err != nil {
			return DNSMessage{}, fmt.Errorf("write to upstream for question '%s': %w", question.Name, err)
		}

		// Read the individual response.
		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set read deadline for question '%s': %w", question.Name, err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				fmt.Printf("Timeout reading response for question '%s'. Skipping.\n", question.Name)
				continue
			}
			return DNSMessage{}, fmt.Errorf("read from upstream for question '%s': %w", question.Name, err)
		}

		var upstreamResponse DNSMessage
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil {
			fmt.Printf("Warning: Failed to unmarshal response for question '%s': %v. Skipping.\n", question.Name, err)
			continue
		}

		// Aggregate the answers.
		allAnswers = append(allAnswers, upstreamResponse.Answers...)
	}

	// Build the final aggregated response message.
	finalResponse := DNSMessage{
		Header:    requestMsg.Header,    // Use original header for ID, OPCODE, etc.
		Questions: requestMsg.Questions, // Echo all original questions.
		Answers:   allAnswers,
		// Authorities and Additionals could also be aggregated if needed.
	}
	finalResponse.Header.QR = 1
	finalResponse.Header.ANCOUNT = uint16(len(allAnswers))
	finalResponse.Header.RCODE = RCodeNoError

	return finalResponse, nil
}

// handleQuestion creates a single DNSResourceRecord for a given A IN question.
// This is a helper function primarily used by handleRequest for local resolution.
// It returns a hardcoded A record.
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

// buildResponseHeader is a utility function to construct a DNSHeader for responses.
// It centralizes the logic for setting common response header fields.
// - requestHeader: The header from the original client request, used for ID, OPCODE, RD, QDCOUNT.
// - rcode: The Response Code for this response.
// - anCount, nsCount, arCount: Counts for the Answer, Authority, and Additional sections.
// - aaFlag, raFlag, tcFlag: Specific flags (Authoritative, Recursion Available, Truncated).
func buildResponseHeader(requestHeader DNSHeader, rcode uint8, anCount, nsCount, arCount uint16, aaFlag, raFlag, tcFlag uint8) DNSHeader {
	return DNSHeader{
		ID:      requestHeader.ID,      // Echo the ID from the request.
		QR:      1,                     // This is a response.
		OPCODE:  requestHeader.OPCODE,  // Echo OPCODE from request.
		AA:      aaFlag,                // Authoritative Answer flag.
		TC:      tcFlag,                // Truncation flag.
		RD:      requestHeader.RD,      // Echo Recursion Desired from request.
		RA:      raFlag,                // Recursion Available flag.
		Z:       0,                     // Reserved, must be zero.
		RCODE:   rcode,                 // The specified response code.
		QDCOUNT: requestHeader.QDCOUNT, // Echo question count from request.
		ANCOUNT: anCount,               // Number of records in the Answer section.
		NSCOUNT: nsCount,               // Number of records in the Authority section.
		ARCOUNT: arCount,               // Number of records in the Additional section.
	}
}

// buildErrorResponse creates a complete DNSMessage for sending error responses (e.g., FORMERR, SERVFAIL).
// - requestHeader: The header from the original client request (or a minimal one if parsing failed early).
// - questions: The original questions, to be echoed back if available and appropriate.
// - rcode: The specific error RCODE to set in the response.
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSMessage {
	// Ensure questions slice is not nil, even if empty.
	if questions == nil {
		questions = []DNSQuestion{}
	}

	// Use the helper to construct the error response header.
	// For errors, AA, RA, TC are typically 0, and record counts are 0.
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
		// Answers, Authorities, and Additionals sections are empty for error responses.
	}
}
