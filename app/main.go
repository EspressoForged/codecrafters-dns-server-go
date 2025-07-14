package main

import (
	"encoding/binary" // Used for quickly getting message ID for FORMERR response
	"flag"
	"fmt"
	"net"
	"os"
)

// resolverAddr is a package-level variable to store the pointer to the resolver address string
// provided by the command-line flag. It's used by goroutines handling requests to determine
// if and where to forward them.
var resolverAddr *string

// main is the entry point for the DNS server application.
// It initializes the server, listens for incoming UDP DNS requests,
// and dispatches them to handler goroutines for processing.
func main() {
	fmt.Println("Logs from your program will appear here!")

	// Define a command-line flag "--resolver" to specify an upstream DNS resolver.
	// The flag stores its value in the package-level 'resolverAddr' variable.
	// Example usage: ./your_server --resolver=8.8.8.8:53
	resolverAddr = flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse() // Parse all defined command-line flags.

	// Resolve the server's own UDP listening address.
	// Uses serverListenAddress constant (defined in constants.go).
	udpAddr, err := net.ResolveUDPAddr("udp", serverListenAddress)
	if err != nil {
		// If the address cannot be resolved, it's a fatal startup error.
		fmt.Printf("Fatal: Failed to resolve UDP address %s: %v\n", serverListenAddress, err)
		os.Exit(1) // Exit with a non-zero status code.
	}

	// Start listening for incoming UDP packets on the resolved address.
	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		// If the server cannot bind to the address (e.g., port in use), it's a fatal startup error.
		fmt.Printf("Fatal: Failed to bind to address %s: %v\n", serverListenAddress, err)
		os.Exit(1)
	}
	// defer udpConn.Close() // Graceful shutdown will handle closing this explicitly.
	// For this version without full graceful shutdown, a simple defer is okay.
	// However, if we add signal handling, the signal handler will close it.
	// For now, let's keep it simple; the OS will reclaim the port on exit.
	// If we were implementing graceful shutdown, this defer would be removed or handled differently.
	defer func() {
		fmt.Println("Closing UDP listener...")
		udpConn.Close()
	}()

	fmt.Printf("DNS Server listening on %s\n", serverListenAddress)
	// Log if forwarding is enabled.
	if resolverAddr != nil && *resolverAddr != "" { // Check flag value.
		fmt.Printf("Forwarding enabled to: %s\n", *resolverAddr)
	}

	// Create a buffer to hold incoming UDP datagrams.
	// Uses defaultBufferSize constant (defined in constants.go).
	buf := make([]byte, defaultBufferSize)

	// Main server loop: continuously read and process incoming requests.
	for {
		// Read a UDP packet. This call blocks until a packet is received or an error occurs.
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			// Handle errors from ReadFromUDP.
			if netErr, ok := err.(net.Error); ok && !netErr.Temporary() && !netErr.Timeout() {
				// A non-temporary, non-timeout error might indicate a problem with the listener itself.
				fmt.Printf("Fatal error receiving data, terminating listener loop: %v\n", err)
				break // Exit the loop on critical errors (e.g., listener closed by another part of app).
			}
			// For temporary errors or timeouts (if a read deadline was set and expired), log and continue.
			fmt.Printf("Error receiving data (continuing): %v\n", err)
			continue // Attempt to continue listening.
		}

		fmt.Printf("Received %d bytes from %s\n", size, source)

		// Make a copy of the received data for the goroutine to prevent data races,
		// as 'buf' will be reused by the main loop for the next ReadFromUDP call.
		requestData := make([]byte, size)
		copy(requestData, buf[:size])

		// Capture the client's address for the goroutine.
		clientAddr := source

		// Launch a new goroutine to handle this request concurrently.
		// This allows the main loop to immediately go back to listening for new requests.
		go func(data []byte, addr *net.UDPAddr) {
			fmt.Printf("Handling request from %s concurrently\n", addr)

			var requestMsg DNSMessage                    // Type from types.go
			parseErr := requestMsg.UnmarshalBinary(data) // Method from marshalling.go
			if parseErr != nil {
				fmt.Printf("Error parsing request from %s: %v\n", addr, parseErr)
				// Attempt to build and send a FORMERR (Format Error) response.
				respHeader := DNSHeader{} // Type from types.go
				// Try to extract the ID from the raw request data for the error response.
				if len(data) >= 2 {
					respHeader.ID = binary.BigEndian.Uint16(data[0:2])
				}
				// If UnmarshalBinary partially populated the header before erroring,
				// use its OPCODE and RD bit for a more complete error response header.
				if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 {
					respHeader.OPCODE = requestMsg.Header.OPCODE
					respHeader.RD = requestMsg.Header.RD
				}

				errorMsg := buildErrorResponse(respHeader, nil, RCodeFormErr) // Func from handler.go, const from constants.go
				responseBytes, serErr := errorMsg.MarshalBinary()             // Method from marshalling.go
				if serErr != nil {
					fmt.Printf("Error serializing FORMERR response for %s: %v\n", addr, serErr)
					return // Cannot serialize the error response, nothing more to do for this request.
				}

				// udpConn is accessible via closure from the main function's scope.
				// It's shared among all goroutines for sending responses.
				_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
				if writeErr != nil {
					fmt.Printf("Failed to send FORMERR response to %s: %v\n", addr, writeErr)
				}
				return // Done processing this malformed request.
			}

			// Request parsed successfully, now process it.
			var responseMsg DNSMessage // Type from types.go
			var processingError error  // To capture errors from handlers like handleForwardRequest.

			firstQuestionName := "N/A" // Default for logging if no questions in request.
			if len(requestMsg.Questions) > 0 {
				firstQuestionName = requestMsg.Questions[0].Name
			}

			// Access the global resolverAddr pointer.
			// Ensure it's not nil before dereferencing (flag.String guarantees non-nil return).
			currentResolverAddr := ""
			if resolverAddr != nil { // Redundant check as flag.String returns non-nil, but safe.
				currentResolverAddr = *resolverAddr
			}

			// Decide whether to forward the request or handle it locally.
			if currentResolverAddr != "" && currentResolverAddr != serverListenAddress {
				// fmt.Printf("Forwarding request (ID: %d) for %s to %s (goroutine)\n", requestMsg.Header.ID, firstQuestionName, currentResolverAddr)
				responseMsg, processingError = handleForwardRequest(requestMsg, currentResolverAddr)
				if processingError != nil {
					// If forwarding failed critically (e.g., timeout, network error),
					// log the error and build a standard SERVFAIL response to send to the client.
					fmt.Printf("Error during forwarding: %v\n", processingError)                             // Replace with log.Printf in Checkpoint 4
					responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail) // Constant from constants.go
				}
			} else {
				// fmt.Printf("Handling request (ID: %d) for %s locally (goroutine)\n", requestMsg.Header.ID, firstQuestionName)
				responseMsg = handleRequest(requestMsg) // Func from handler.go
				// handleRequest currently doesn't return an error, so processingError remains nil.
			}

			// Serialize the final response message (either success or error response from above).
			responseBytes, serErr := responseMsg.MarshalBinary() // Method from marshalling.go
			if serErr != nil {
				// This is a critical error: failed to serialize even a potentially simple error response.
				fmt.Printf("Error serializing final response (ID: %d) for %s: %v (goroutine)\n", responseMsg.Header.ID, firstQuestionName, serErr)
				// Try to send a very basic SERVFAIL if even the above failed.
				errorMsg := buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail) // Func from handler.go
				responseBytes, _ = errorMsg.MarshalBinary()                                            // Assume this minimal error response serialization works.
				if len(responseBytes) > 0 {
					_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
					if writeErr != nil {
						fmt.Printf("Failed to send fallback SERVFAIL to %s: %v (goroutine)\n", addr, writeErr)
					}
				}
				return // Done with this request.
			}

			// Send the response back to the client.
			_, writeErr := udpConn.WriteToUDP(responseBytes, addr)
			if writeErr != nil {
				fmt.Printf("Failed to send response (ID: %d) to %s: %v (goroutine)\n", responseMsg.Header.ID, addr, writeErr)
			} else {
				fmt.Printf("Sent response (ID: %d, RCODE: %d, AN: %d) to %s (goroutine)\n", responseMsg.Header.ID, responseMsg.Header.RCODE, responseMsg.Header.ANCOUNT, addr)
			}
		}(requestData, clientAddr) // Pass the copied data and client address to the goroutine.
	} // End of main server loop.
}
