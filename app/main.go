package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	// "time" // Not directly needed in this file anymore
	// "bytes" // Not directly needed in this file anymore
	// "strings" // Not directly needed in this file anymore
	// "io" // Not directly needed in this file anymore
	// "errors" // Not directly needed here, errors handled by called funcs
)

// resolverAddr is a package-level variable to store the pointer from flag.String.
// This allows it to be accessed by the goroutines launched from main.
var resolverAddr *string

func main() {
	fmt.Println("Logs from your program will appear here!")

	// Define command-line flag for the resolver address
	resolverAddr = flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse() // Parse the command-line flags

	// Resolve the UDP address for the server to listen on
	// Uses serverListenAddress from constants.go
	udpAddr, err := net.ResolveUDPAddr("udp", serverListenAddress)
	if err != nil {
		fmt.Printf("Fatal: Failed to resolve UDP address %s: %v\n", serverListenAddress, err)
		os.Exit(1)
	}

	// Start listening on the UDP port
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Printf("Fatal: Failed to bind to address %s: %v\n", serverListenAddress, err)
		os.Exit(1)
	}
	defer udpConn.Close() // Close the listener when main exits

	fmt.Printf("DNS Server listening on %s\n", serverListenAddress)
	if resolverAddr != nil && *resolverAddr != "" { // Check if resolverAddr is non-nil before dereferencing
		fmt.Printf("Forwarding enabled to: %s\n", *resolverAddr)
	}

	// Buffer for incoming UDP packets
	// Uses defaultBufferSize from constants.go
	buf := make([]byte, defaultBufferSize)

	for {
		// Read incoming UDP packet
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			// Handle errors from ReadFromUDP
			if netErr, ok := err.(net.Error); ok && !netErr.Temporary() && !netErr.Timeout() {
				// A non-temporary, non-timeout error might indicate a problem with the listener itself.
				fmt.Printf("Fatal error receiving data, terminating: %v\n", err)
				break // Exit the loop on critical errors
			}
			// For temporary errors or timeouts (if a deadline was set), log and continue.
			fmt.Printf("Error receiving data: %v\n", err)
			continue
		}

		// Make a copy of the received data for the goroutine
		requestData := make([]byte, size)
		copy(requestData, buf[:size])

		// Capture the client's address for the goroutine
		clientAddr := source

		// Launch a goroutine to handle the request concurrently
		go func(data []byte, addr *net.UDPAddr) {
			fmt.Printf("Handling request from %s concurrently\n", addr)

			var requestMsg DNSMessage                    // Type from types.go
			parseErr := requestMsg.UnmarshalBinary(data) // Method from marshalling.go
			if parseErr != nil {
				fmt.Printf("Error parsing request from %s: %v\n", addr, parseErr)
				// Attempt to build and send a FORMERR response
				respHeader := DNSHeader{} // Type from types.go
				if len(data) >= 2 {       // Try to get ID from raw data if parsing failed early
					respHeader.ID = binary.BigEndian.Uint16(data[0:2])
				}
				// If UnmarshalBinary partially populated the header, use its OPCODE and RD
				if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 {
					respHeader.OPCODE = requestMsg.Header.OPCODE
					respHeader.RD = requestMsg.Header.RD
				}

				errorMsg := buildErrorResponse(respHeader, nil, RCodeFormErr) // Func from handler.go, const from constants.go
				responseBytes, serErr := errorMsg.MarshalBinary()             // Method from marshalling.go
				if serErr != nil {
					fmt.Printf("Error serializing FORMERR for %s: %v\n", addr, serErr)
					return // Cannot send error response
				}
				// udpConn is accessible via closure from the main function's scope
				_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
				if writeErr != nil {
					fmt.Printf("Failed to send FORMERR response to %s: %v\n", addr, writeErr)
				}
				return // Done with this malformed request
			}

			// Request parsed successfully, now process it
			var responseMsg DNSMessage // Type from types.go
			var processingError error

			firstQuestionName := "N/A"
			if len(requestMsg.Questions) > 0 {
				firstQuestionName = requestMsg.Questions[0].Name
			}

			// Access the global resolverAddr (pointer)
			// Ensure it's not nil before dereferencing, though flag.String always returns non-nil.
			currentResolverAddr := ""
			if resolverAddr != nil {
				currentResolverAddr = *resolverAddr
			}

			if currentResolverAddr != "" && currentResolverAddr != serverListenAddress {
				// fmt.Printf("Forwarding request (ID: %d) for %s to %s (goroutine)\n", requestMsg.Header.ID, firstQuestionName, currentResolverAddr)
				responseMsg, processingError = handleForwardRequest(requestMsg, currentResolverAddr) // Func from handler.go
				if processingError != nil {
					fmt.Printf("Error forwarding request (ID: %d) for %s: %v (goroutine)\n", requestMsg.Header.ID, firstQuestionName, processingError)
					responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail) // Func from handler.go
				}
			} else {
				// fmt.Printf("Handling request (ID: %d) for %s locally (goroutine)\n", requestMsg.Header.ID, firstQuestionName)
				responseMsg = handleRequest(requestMsg) // Func from handler.go
			}

			// Serialize the final response message
			responseBytes, serErr := responseMsg.MarshalBinary() // Method from marshalling.go
			if serErr != nil {
				fmt.Printf("Error serializing response (ID: %d) for %s: %v (goroutine)\n", responseMsg.Header.ID, firstQuestionName, serErr)
				// If main response serialization fails, try to send a SERVFAIL
				errorMsg := buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail) // Func from handler.go
				responseBytes, _ = errorMsg.MarshalBinary()                                            // Assume error response serialization works
				if len(responseBytes) > 0 {
					_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
					if writeErr != nil {
						fmt.Printf("Failed to send fallback SERVFAIL to %s: %v (goroutine)\n", addr, writeErr)
					}
				}
				return // Done with this request
			}

			// Send the response
			_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
			if writeErr != nil {
				fmt.Printf("Failed to send response (ID: %d) to %s: %v (goroutine)\n", responseMsg.Header.ID, addr, writeErr)
			} else {
				fmt.Printf("Sent response (ID: %d, RCODE: %d, AN: %d) to %s (goroutine)\n", responseMsg.Header.ID, responseMsg.Header.RCODE, responseMsg.Header.ANCOUNT, addr)
			}
		}(requestData, clientAddr) // Pass the copied data and client address to the goroutine
	}
}
