package main

// DNSHeader defines the structure of a DNS message header.
type DNSHeader struct {
	ID      uint16 // Packet Identifier (ID)
	QR      uint8  // Query/Response Flag (QR): 0 for query, 1 for response.
	OPCODE  uint8  // Operation Code (OPCODE): Specifies kind of query in this message.
	AA      uint8  // Authoritative Answer Flag (AA): Valid in responses.
	TC      uint8  // Truncation Flag (TC): Specifies that this message was truncated.
	RD      uint8  // Recursion Desired Bit (RD): Directed to the name server.
	RA      uint8  // Recursion Available Bit (RA): Set or cleared in a response.
	Z       uint8  // Reserved for future use (Z): Must be zero in all queries and responses.
	RCODE   uint8  // Response Code (RCODE): Set as part of responses.
	QDCOUNT uint16 // Question Count: Number of entries in the question section.
	ANCOUNT uint16 // Answer Record Count: Number of RRs in the answer section.
	NSCOUNT uint16 // Authority Record Count: Number of RRs in the authority records section.
	ARCOUNT uint16 // Additional Record Count: Number of RRs in the additional records section.
}

// DNSQuestion defines the structure of a question in a DNS message.
// This section is used to carry the "question" for the name server.
type DNSQuestion struct {
	Name  string // QNAME: A domain name represented as a sequence of labels.
	Type  uint16 // QTYPE: A two octet code which specifies the type of the query.
	Class uint16 // QCLASS: A two octet code that specifies the class of the query.
}

// DNSResourceRecord defines the structure of an answer, authority, or additional record.
type DNSResourceRecord struct {
	Name     string // NAME: The domain name to which this resource record pertains.
	Type     uint16 // TYPE: Two octets containing one ofนอก the RR type codes.
	Class    uint16 // CLASS: Two octets which specify the class of the data in the RDATA field.
	TTL      uint32 // TTL: A 32 bit unsigned integer that specifies the time interval (in seconds) that the resource record may be cached.
	RDLength uint16 // RDLENGTH: An unsigned 16 bit integer that specifies the length in octets of the RDATA field.
	RData    []byte // RDATA: A variable length string of octets that describes the resource.
}

// DNSMessage encapsulates an entire DNS message, including all its sections.
type DNSMessage struct {
	Header      DNSHeader
	Questions   []DNSQuestion
	Answers     []DNSResourceRecord
	Authorities []DNSResourceRecord
	Additionals []DNSResourceRecord
}
