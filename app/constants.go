package main

import (
	"errors"
	"time"
)

// --- DNS Protocol Constants ---

// HEADER_SIZE is the fixed size of the DNS header in bytes.
const HEADER_SIZE uint16 = 12

// UDP_ADDRESS is a legacy default listen address, consider using serverListenAddress for clarity.
const UDP_ADDRESS string = "127.0.0.1:2053"

// defaultBufferSize is the standard buffer size for UDP DNS messages.
const defaultBufferSize int = 512

// --- DNS Record Type Constants (QTYPE and TYPE fields) ---
// These specify the type of a DNS record or query.
const (
	dnsTypeA   uint16 = 1 // A host address (IPv4)
	dnsClassIN uint16 = 1 // INternet class (the most common class)
	// Other common types could be added here (e.g., dnsTypeAAAA, dnsTypeMX, dnsTypeCNAME, etc.)
)

// --- RCODE (Response Code) Constants ---
// These codes indicate the status of a DNS query response.
const (
	RCodeNoError        uint8 = 0 // No error condition.
	RCodeFormErr        uint8 = 1 // Format error: The name server was unable to interpret the query.
	RCodeServFail       uint8 = 2 // Server failure: The name server was unable to process this query due to a problem with the name server.
	RCodeNxDomain       uint8 = 3 // Name Error: The domain name referenced in the query does not exist. (Meaningful for authoritative servers).
	RCodeNotImplemented uint8 = 4 // Not Implemented: The name server does not support the requested kind of query.
	// RCodeRefused uint8 = 5 // Refused: Policy reasons. (Not currently used by this server)
)

// --- Other DNS Protocol Values ---

// defaultTTL is the default Time-To-Live for resource records served by this server, in seconds.
const defaultTTL uint32 = 60

// domainNameLabelTerminator is the null byte (0x00) that terminates a sequence of labels in a domain name.
const domainNameLabelTerminator byte = 0x00

// domainNamePointerMask is used to detect if a length byte in a domain name is a pointer (compression).
// If the first two bits are set (11000000 = 0xC0), it's a pointer.
const domainNamePointerMask byte = 0xC0

// maxLabelLength is the maximum length of a single label in a domain name (e.g., "www").
const maxLabelLength int = 63

// maxDomainNameLength is the maximum total length of a domain name string representation (e.g., "www.example.com").
// The wire format has a limit of 255 octets for the entire name, including length bytes and terminator.
const maxDomainNameLength int = 255

// maxDNSRecursionDepth is an arbitrary limit to prevent infinite loops when parsing domain name pointers.
const maxDNSRecursionDepth int = 10

// --- Server Behavior Constants ---

// defaultTimeout is the default network timeout for operations like dialing or reading from upstream.
const defaultTimeout = 2 * time.Second

// serverListenAddress is the specific IP address and port this server instance will listen on.
const serverListenAddress = "127.0.0.1:2053"

// --- Global Variables ---

// hardcodedRData is example RData for an A record, typically pointing to a well-known IP like Google DNS.
// Used for the simple local A record responses.
var hardcodedRData = []byte{8, 8, 8, 8}

// Pre-defined error variables for common parsing and validation issues.
// These can be used with errors.Is() for specific error checking.
var (
	// errBufferTooShort indicates that an input buffer was shorter than expected for a given operation.
	errBufferTooShort = errors.New("buffer too short")
	// errMalformedPacket indicates a general issue with the format or structure of a DNS packet.
	errMalformedPacket = errors.New("malformed packet")
	// errPointerOutOfBounds indicates a domain name compression pointer refers to an offset outside the message.
	errPointerOutOfBounds = errors.New("pointer out of bounds")
	// errLabelLengthInvalid indicates a label in a domain name exceeds the maximum allowed length (63 bytes).
	errLabelLengthInvalid = errors.New("invalid label length")
	// errDomainNameTooLong indicates a fully reconstructed domain name string exceeds the maximum allowed length (255 chars).
	errDomainNameTooLong = errors.New("domain name exceeds max length")
	// errMaxRecursionReached indicates that the parsing of domain name pointers exceeded the maximum allowed depth.
	errMaxRecursionReached = errors.New("max recursion depth reached")
)
