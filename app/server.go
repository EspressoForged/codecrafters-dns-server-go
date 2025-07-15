package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"sync"
)

// Server encapsulates all the logic and state for the DNS server.
type Server struct {
	listenAddr   string
	resolverAddr string
	listener     *net.UDPConn
	logger       *slog.Logger
	bufferPool   *sync.Pool
}

// NewServer creates and initializes a new DNS server instance.
func NewServer(listenAddr, resolverAddr string, logger *slog.Logger) *Server {
	s := &Server{
		listenAddr:   listenAddr,
		resolverAddr: resolverAddr,
		logger:       logger,
	}

	// Initialize the buffer pool.
	s.bufferPool = &sync.Pool{
		New: func() any {
			// Allocate a buffer of the default size.
			b := make([]byte, defaultBufferSize)
			return &b
		},
	}

	return s
}

// Run starts the DNS server, listening for and handling incoming requests.
// This function blocks until the listener is closed, either by an error or a call to Shutdown.
func (s *Server) Run(ctx context.Context) error { // <-- Accept context
	udpAddr, err := net.ResolveUDPAddr("udp", s.listenAddr)
	if err != nil {
		return fmt.Errorf("failed to resolve UDP address: %w", err)
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("failed to bind to address: %w", err)
	}
	s.listener = udpConn

	s.logger.Info("DNS Server listening on", "address", s.listenAddr)
	if s.resolverAddr != "" {
		s.logger.Info("Forwarding enabled to: ", "address", s.resolverAddr)
	}

	bufPtr := s.bufferPool.Get().(*[]byte)
	buf := *bufPtr

	// Main server loop
	for {
		// Note: We could use the context to set a read deadline or other cancellation logic here,
		// but simply closing the listener from another goroutine is the most direct way to unblock ReadFromUDP.
		size, source, err := s.listener.ReadFromUDP(buf)
		if err != nil {
			s.bufferPool.Put(bufPtr)

			// When Shutdown() closes the listener, ReadFromUDP will return an error.
			// We check if the context is done to determine if this was an intentional shutdown.
			select {
			case <-ctx.Done():
				// This was an intentional shutdown.
				return nil
			default:
				// This was an unexpected error.
				s.logger.Error("Error receiving data: ", "error", err)
				return err
			}
		}

		go s.handleConnection(source, buf[:size], bufPtr)
	}
}

// Shutdown gracefully shuts down the server by closing the UDP listener.
func (s *Server) Shutdown() error {
	s.logger.Info("Shutting down listener...")
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

// handleConnection is the entry point for a new goroutine that processes a single DNS query.
func (s *Server) handleConnection(clientAddr *net.UDPAddr, requestData []byte, pooledBufferPtr *[]byte) {
	defer s.bufferPool.Put(pooledBufferPtr)

	s.logger.Info("handling request", "client_addr", clientAddr.String())

	var requestMsg DNSMessage
	if err := requestMsg.UnmarshalBinary(requestData); err != nil {
		s.logger.Error("failed to parse request", "client_addr", clientAddr.String(), "error", err)
		respHeader := DNSHeader{}
		if len(requestData) >= 2 {
			respHeader.ID = binary.BigEndian.Uint16(requestData[0:2])
		}
		errorMsg := buildErrorResponse(respHeader, nil, rCodeFormErr)
		responseBytes, _ := errorMsg.MarshalBinary()
		s.listener.WriteToUDP(responseBytes, clientAddr)
		return
	}

	if requestMsg.Header.TC == 1 {
		s.logger.Warn("Warning: Received truncated message (TC flag set in header)")
	}

	var responseMsg DNSMessage
	var processingError error
	if s.resolverAddr != "" {
		responseMsg, processingError = handleForwardRequest(requestMsg, s.resolverAddr, s.logger)
		if processingError != nil {
			s.logger.Error("Error during forwarding: ", "error", processingError)
			responseMsg = buildErrorResponse(requestMsg.Header, requestMsg.Questions, rCodeServFail)
		}
	} else {
		responseMsg = handleRequest(requestMsg)
	}

	responseBytes, err := responseMsg.MarshalBinary()
	if err != nil {
		s.logger.Error("Error serializing final response", "client_addr", clientAddr.String(), "error", err)
		return
	}

	_, err = s.listener.WriteToUDP(responseBytes, clientAddr)
	if err != nil {
		s.logger.Error("Failed to send response", "client_addr", clientAddr.String(), "error", err)
	}
}
