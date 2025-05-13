package main

import (
	"fmt"
	"net"
	"time"
	// This file primarily uses types and constants defined in other files of package main
	// (which will eventually be in the 'dns' package).
)

// handleRequest processes an incoming DNSMessage locally.
// For this basic server, it only generates a hardcoded A record response
// for A IN queries and returns RCodeNotImplemented or RCodeNoError otherwise.
// It does not perform any recursive resolution itself.
func handleRequest(requestMsg DNSMessage) DNSMessage { // Types from types.go
	answers := []DNSResourceRecord{} // Slice to hold any generated answer RRs. // Type from types.go

	// Iterate through questions in the request.
	for _, q := range requestMsg.Questions {
		// This server only provides a hardcoded answer for A IN queries.
		if q.Type == dnsTypeA && q.Class == dnsClassIN { // Constants from constants.go
			answers = append(answers, handleQuestion(q)) // Generate the A record.
		}
	}

	var rCode uint8
	// If the original request had a non-standard OPCODE, this server cannot handle it.
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery (standard query) is 0.
		rCode = RCodeNotImplemented // Constant from constants.go
	} else {
		// For standard queries:
		// If questions were asked but no answers generated (e.g., for unhandled types like AAAA),
		// this server, not being authoritative, should still return NoError.
		// An authoritative server might return NxDomain if the name doesn't exist.
		rCode = RCodeNoError // Constant from constants.go
	}

	// Construct the response header using the helper.
	responseHdr := buildResponseHeader( // Helper function in this file
		requestMsg.Header,    // Base the response on the request's header.
		rCode,                // The determined response code.
		uint16(len(answers)), // ANCOUNT: Number of answer RRs.
		0,                    // NSCOUNT: No authority records in this simple response.
		0,                    // ARCOUNT: No additional records.
		0,                    // AA (Authoritative Answer): This server is not authoritative.
		0,                    // RA (Recursion Available): Recursion is not available for local handling.
		0,                    // TC (Truncation): Message is not truncated.
	)

	// Construct the full DNS response message.
	return DNSMessage{ // Type from types.go
		Header:    responseHdr,
		Questions: requestMsg.Questions, // Echo the original questions back.
		Answers:   answers,
		// Authorities and Additionals slices are empty for this simple local response.
	}
}

// handleForwardRequest forwards an incoming DNSMessage to an upstream resolver,
// processing each question individually and aggregating the results.
// It returns the aggregated DNSMessage response or an error if forwarding fails critically.
func handleForwardRequest(requestMsg DNSMessage, upstreamResolverAddr string) (DNSMessage, error) { // Types from types.go
	// Establish a UDP connection to the upstream resolver.
	conn, err := net.DialTimeout("udp", upstreamResolverAddr, defaultTimeout) // Constant from constants.go
	if err != nil {
		return DNSMessage{}, fmt.Errorf("dial upstream resolver %s: %w", upstreamResolverAddr, err)
	}
	defer conn.Close()

	// Slices to aggregate records from all upstream responses.
	allAnswers := []DNSResourceRecord{}     // Type from types.go
	allAuthorities := []DNSResourceRecord{} // Type from types.go
	allAdditionals := []DNSResourceRecord{} // Type from types.go

	// Variables to determine the final aggregated header flags.
	var bestRCODE uint8 = RCodeNoError // Start with NoError, will be updated based on upstream responses. Constant from constants.go
	var recursionAvailable uint8 = 0   // Assume recursion not available unless an upstream server says so.
	var authoritativeAnswer uint8 = 0  // Assume answers are not authoritative unless upstream says so.
	var truncationObserved uint8 = 0   // Assume message not truncated unless upstream says so.
	anySuccessfulForward := false      // Tracks if at least one question was successfully forwarded and its response parsed.

	responseBuffer := make([]byte, defaultBufferSize) // Constant from constants.go

	// Process each question in the original request individually.
	for _, question := range requestMsg.Questions {
		// Create a new DNSMessage for this single question to forward.
		// It uses the original request's header as a base (for ID, RD bit, OPCODE).
		singleQuestionMsg := DNSMessage{ // Type from types.go
			Header:    requestMsg.Header,
			Questions: []DNSQuestion{question}, // Type from types.go
			// Answers, Authorities, Additionals are empty for this outgoing request.
		}
		// Set counts specifically for this single-question request.
		singleQuestionMsg.Header.QDCOUNT = 1
		singleQuestionMsg.Header.ANCOUNT = 0
		singleQuestionMsg.Header.NSCOUNT = 0
		singleQuestionMsg.Header.ARCOUNT = 0

		// Serialize the single-question message.
		reqBytes, err := singleQuestionMsg.MarshalBinary() // Method from marshalling.go
		if err != nil {
			// If serialization fails (e.g., invalid domain name in question), log and skip this question.
			fmt.Printf("Error serializing forward request for question '%s': %v. Skipping.\n", question.Name, err)
			continue
		}

		// Send the request to the upstream resolver with a write deadline.
		if err := conn.SetWriteDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set write deadline for question '%s': %w", question.Name, err)
		}
		if _, err = conn.Write(reqBytes); err != nil {
			// If writing fails, it's a critical error for the forwarding operation.
			return DNSMessage{}, fmt.Errorf("write to upstream for question '%s': %w", question.Name, err)
		}

		// Read the response from the upstream resolver with a read deadline.
		if err := conn.SetReadDeadline(time.Now().Add(defaultTimeout)); err != nil {
			return DNSMessage{}, fmt.Errorf("set read deadline for question '%s': %w", question.Name, err)
		}
		n, err := conn.Read(responseBuffer)
		if err != nil {
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				fmt.Printf("Timeout reading response for question '%s' from %s. Skipping.\n", question.Name, upstreamResolverAddr)
				continue // Try the next question if this one times out.
			}
			// Other read errors are treated as critical.
			return DNSMessage{}, fmt.Errorf("read from upstream for question '%s': %w", question.Name, err)
		}

		// Parse the upstream server's response.
		var upstreamResponse DNSMessage                                              // Type from types.go
		if err := upstreamResponse.UnmarshalBinary(responseBuffer[:n]); err != nil { // Method from marshalling.go
			fmt.Printf("Warning: Failed to unmarshal upstream response for question '%s': %v. Skipping.\n", question.Name, err)
			// If parsing fails, consider it a server failure for this attempt.
			if bestRCODE != RCodeServFail { // Prioritize SERVFAIL if already set.
				bestRCODE = RCodeServFail
			}
			continue // Skip this malformed response.
		}

		anySuccessfulForward = true // Mark that at least one network interaction was successful.

		// Update the aggregated RCODE based on a priority system.
		// More severe RCODEs from any upstream response take precedence.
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

		// Consolidate header flags from upstream responses.
		// AA: If any answer providing response was authoritative, try to reflect that.
		if len(upstreamResponse.Answers) > 0 && authoritativeAnswer == 0 { // Take AA from first response with answers.
			authoritativeAnswer = upstreamResponse.Header.AA
		}
		// RA: If any upstream server indicates recursion is available, set RA.
		if upstreamResponse.Header.RA == 1 {
			recursionAvailable = 1
		}
		// TC: If any upstream response was truncated, set TC.
		if upstreamResponse.Header.TC == 1 {
			truncationObserved = 1
		}

		// Aggregate all records.
		allAnswers = append(allAnswers, upstreamResponse.Answers...)
		allAuthorities = append(allAuthorities, upstreamResponse.Authorities...)
		allAdditionals = append(allAdditionals, upstreamResponse.Additionals...)
	} // End of loop through questions.

	// Determine the final RCODE for the aggregated response.
	finalRCode := bestRCODE
	// If no questions were successfully forwarded (e.g., all timed out or resulted in unparsable responses),
	// and there were questions to begin with, consider it a server failure on our part.
	if !anySuccessfulForward && requestMsg.Header.QDCOUNT > 0 {
		finalRCode = RCodeServFail
	}

	// If the original client request had a non-standard OPCODE,
	// our response's RCODE must be NotImplemented, and AA/RA flags should be cleared.
	if requestMsg.Header.OPCODE != 0 { // OpCodeQuery (standard query) is 0.
		finalRCode = RCodeNotImplemented
		authoritativeAnswer = 0 // Cannot be authoritative for non-standard queries.
		recursionAvailable = 0  // Recursion not applicable/meaningful for such queries.
	}

	// Use the new helper to build the final response header.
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

	// Construct the final DNS message to send back to the client.
	return DNSMessage{ // Type from types.go
		Header:      finalHeader,
		Questions:   requestMsg.Questions, // Echo original questions.
		Answers:     allAnswers,
		Authorities: allAuthorities,
		Additionals: allAdditionals,
	}, nil
}

// handleQuestion creates a single DNSResourceRecord for a given A IN question.
// This is a helper function primarily used by handleRequest for local resolution.
// It returns a hardcoded A record.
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

// buildResponseHeader is a utility function to construct a DNSHeader for responses.
// It centralizes the logic for setting common response header fields.
// - requestHeader: The header from the original client request, used for ID, OPCODE, RD, QDCOUNT.
// - rcode: The Response Code for this response.
// - anCount, nsCount, arCount: Counts for the Answer, Authority, and Additional sections.
// - aaFlag, raFlag, tcFlag: Specific flags (Authoritative, Recursion Available, Truncated).
func buildResponseHeader(requestHeader DNSHeader, rcode uint8, anCount, nsCount, arCount uint16, aaFlag, raFlag, tcFlag uint8) DNSHeader { // Type from types.go
	return DNSHeader{ // Type from types.go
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
func buildErrorResponse(requestHeader DNSHeader, questions []DNSQuestion, rcode uint8) DNSMessage { // Types from types.go
	// Ensure questions slice is not nil, even if empty.
	if questions == nil {
		questions = []DNSQuestion{} // Type from types.go
	}

	// Use the helper to construct the error response header.
	// For errors, AA, RA, TC are typically 0, and record counts are 0.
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
	// For error responses, QDCOUNT should reflect the number of questions being echoed.
	// If questions could not be parsed (e.g., for FORMERR on a very malformed packet),
	// this might be 0 if `questions` is empty/nil.
	errorHdr.QDCOUNT = uint16(len(questions))

	return DNSMessage{ // Type from types.go
		Header:    errorHdr,
		Questions: questions, // Echo questions back to the client if they were parsed.
		// Answers, Authorities, and Additionals sections are empty for error responses.
	}
}
