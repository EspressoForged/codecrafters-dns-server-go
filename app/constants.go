package main

import (
	"errors"
	"time"
)

// Constants for DNS message structure and values
const (
	HEADER_SIZE               uint16 = 12
	UDP_ADDRESS               string = "127.0.0.1:2053" // Default listen address, might be overridden by serverListenAddress
	defaultBufferSize         int    = 512
	dnsTypeA                  uint16 = 1
	dnsClassIN                uint16 = 1
	RCodeNoError              uint8  = 0
	RCodeFormErr              uint8  = 1
	RCodeServFail             uint8  = 2
	RCodeNxDomain             uint8  = 3
	RCodeNotImplemented       uint8  = 4
	defaultTTL                uint32 = 60
	domainNameLabelTerminator byte   = 0x00
	domainNamePointerMask     byte   = 0xC0
	maxLabelLength            int    = 63
	maxDomainNameLength       int    = 255 // String representation max length
	maxDNSRecursionDepth      int    = 10  // For parsing domain name pointers
	defaultTimeout                   = 2 * time.Second
)

// serverListenAddress is the specific address this server instance will listen on.
// It's kept separate from UDP_ADDRESS to distinguish a general default vs. instance config.
const serverListenAddress = "127.0.0.1:2053"

// hardcodedRData is an example RData for A records.
var hardcodedRData = []byte{8, 8, 8, 8}

// Pre-defined error variables for common parsing issues.
var (
	errBufferTooShort = errors.New("buffer too short")
	// errMalformedPacket     = errors.New("malformed packet")
	errPointerOutOfBounds  = errors.New("pointer out of bounds")
	errLabelLengthInvalid  = errors.New("invalid label length")
	errDomainNameTooLong   = errors.New("domain name exceeds max length")
	errMaxRecursionReached = errors.New("max recursion depth reached")
)
