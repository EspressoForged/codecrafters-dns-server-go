package main

import (
	"encoding/binary"
	"log"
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
		log.Fatalf("failed to resolve UDP address: %v", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		log.Fatalf("failed to bind to address: %v", err)
	}
	defer udpConn.Close()
	s.listener = udpConn // Store the listener for use in handlers

	log.Printf("DNS Server listening on %s", s.listenAddr)
	if s.resolverAddr != "" {
		log.Printf("Forwarding enabled to: %s", s.resolverAddr)
	}

	buf := make([]byte, defaultBufferSize)

	// Main server loop
	for {
		size, source, err := s.listener.ReadFromUDP(buf)
		if err != nil {
			log.Printf("Error receiving data (continuing): %v", err)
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
	log.Printf("Handling request from %s concurrently", clientAddr)

	var requestMsg DNSMessage
	if err := requestMsg.UnmarshalBinary(requestData); err != nil {
		log.Printf("Error parsing request from %s: %v", clientAddr, err)

		respHeader := DNSHeader{}
		if len(requestData) >= 2 {
			respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
		}
		if requestMsg.Header.OPCODE != 0 || requestMsg.Header.RD != 0 {
			respHeader.OPCODE = requestMsg.Header.OPCODE
			respHeader.RD = requestMsg.Header.RD
		}

		// The call to buildErrorResponse now correctly uses the RCodeFormErr constant of type RCode.
		errorMsg := buildErrorResponse(respHeader, nil, rCodeFormErr)
		responseBytes, serErr := errorMsg.MarshalBinary()
		if serErr != nil {
			log.Printf("Error serializing FORMERR response for %s: %v", clientAddr, serErr)
			return
		}

		_, writeErr := s.listener.WriteToUDP(responseBytes, clientAddr)
		if writeErr != nil {
			log.Printf("Failed to send FORMERR response to %s: %v", clientAddr, writeErr)
		}
		return
	}

	var responseMsg DNSMessage
	var processingError error

	// Decide whether to forward the request or handle it locally using the server's configuration.
	if s.resolverAddr != "" {
		responseMsg, processingError = handleForwardRequest(requestMsg, s.resolverAddr)
		if processingError != nil {
			log.Printf("Error during forwarding: %v", processingError)
			responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, rCodeServFail)
		}
	} else {
		responseMsg = handleRequest(requestMsg)
	}

	responseBytes, err := responseMsg.MarshalBinary()
	if err != nil {
		log.Printf("Error serializing final response for %s: %v", clientAddr, err)
		// Fallback to sending a basic SERVFAIL if serialization of the primary response fails.
		errorMsg := buildErrorResponse(requestMsg.Header, requestMsg.Questions, rCodeServFail)
		responseBytes, _ = errorMsg.MarshalBinary()
		if len(responseBytes) > 0 {
			_, writeErr := s.listener.WriteToUDP(responseBytes, clientAddr)
			if writeErr != nil {
				log.Printf("Failed to send fallback SERVFAIL to %s: %v", clientAddr, writeErr)
			}
		}
		return
	}

	_, err = s.listener.WriteToUDP(responseBytes, clientAddr)
	if err != nil {
		log.Printf("Failed to send response to %s: %v", clientAddr, err)
	}
}
