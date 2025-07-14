package main

import (
	"encoding/binary"
	"fmt"
	"net"
)

// Server encapsulates all the logic and state for the DNS server.
type Server struct {
	listenAddr   string
	resolverAddr string
	listener     *net.UDPConn
}

// NewServer creates and initializes a new DNS server instance.
func NewServer(listenAddr, resolverAddr string) *Server {
	return &Server{
		listenAddr:   listenAddr,
		resolverAddr: resolverAddr,
	}
}

// Run starts the DNS server, listening for and handling incoming requests.
// This function blocks until a critical error occurs.
func (s *Server) Run() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to bind to address: %w", err)
	}
	defer udpConn.Close()
	s.listener = udpConn // Store the listener for use in handlers

	fmt.Printf("DNS Server listening on %s\n", s.listenAddr)
	if s.resolverAddr != "" {
		fmt.Printf("Forwarding enabled to: %s\n", s.resolverAddr)
	}

	buf := make([]byte, defaultBufferSize)

	// Main server loop
	for {
		size, source, err := s.listener.ReadFromUDP(buf)
		if err != nil {
			fmt.Printf("Error receiving data (continuing): %v\n", err)
			continue
		}

		requestData := make([]byte, size)
		copy(requestData, buf[:size])

		// Launch a goroutine to handle the request concurrently.
		go s.handleConnection(source, requestData)
	}
}

// handleConnection is the entry point for a new goroutine that processes a single DNS query.
func (s *Server) handleConnection(clientAddr *net.UDPAddr, requestData []byte) {
	fmt.Printf("Handling request from %s concurrently\n", clientAddr)

	var requestMsg DNSMessage
	if err := requestMsg.UnmarshalBinary(requestData); err != nil {
		fmt.Printf("Error parsing request from %s: %v\n", clientAddr, err)

		respHeader := DNSHeader{}
		if len(requestData) >= 2 {
			respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
		}
		if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 {
			respHeader.OPCODE = requestMsg.Header.OPCODE
			respHeader.RD = requestMsg.Header.RD
		}

		// The call to buildErrorResponse now correctly uses the RCodeFormErr constant of type RCode.
		errorMsg := buildErrorResponse(respHeader, nil, RCodeFormErr)
		responseBytes, serErr := errorMsg.MarshalBinary()
		if serErr != nil {
			fmt.Printf("Error serializing FORMERR response for %s: %v\n", clientAddr, serErr)
			return
		}

		_, writeErr := s.listener.WriteToUDP(responseBytes, clientAddr)
		if writeErr != nil {
			fmt.Printf("Failed to send FORMERR response to %s: %v\n", clientAddr, writeErr)
		}
		return
	}

	var responseMsg DNSMessage
	var processingError error

	// Decide whether to forward the request or handle it locally using the server's configuration.
	if s.resolverAddr != "" {
		responseMsg, processingError = handleForwardRequest(requestMsg, s.resolverAddr)
		if processingError != nil {
			fmt.Printf("Error during forwarding: %v\n", processingError)
			// The call to buildErrorResponse now correctly uses the RCodeServFail constant of type RCode.
			responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail)
		}
	} else {
		responseMsg = handleRequest(requestMsg)
	}

	responseBytes, err := responseMsg.MarshalBinary()
	if err != nil {
		fmt.Printf("Error serializing final response for %s: %v\n", clientAddr, err)
		// Fallback to sending a basic SERVFAIL if serialization of the primary response fails.
		errorMsg := buildErrorResponse(requestMsg.Header, requestMsg.Questions, RCodeServFail)
		responseBytes, _ = errorMsg.MarshalBinary()
		if len(responseBytes) > 0 {
			_, writeErr := s.listener.WriteToUDP(responseBytes, clientAddr)
			if writeErr != nil {
				fmt.Printf("Failed to send fallback SERVFAIL to %s: %v\n", clientAddr, writeErr)
			}
		}
		return
	}

	_, err = s.listener.WriteToUDP(responseBytes, clientAddr)
	if err != nil {
		fmt.Printf("Failed to send response to %s: %v\n", clientAddr, err)
	}
}
