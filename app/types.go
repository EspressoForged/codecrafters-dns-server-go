package main

// DNSHeader defines the structure of a DNS message header.
// The header contains parameters that control the query and provide status information in responses.
// All multi-octet fields in the header are transmitted in big-endian order (network byte order).
type DNSHeader struct {
	ID uint16 // ID is a 16-bit identifier assigned by the program that generates a query.
	// This identifier is copied the corresponding reply and can be used by the requester
	// to match replies to outstanding queries.

	// Flags (16 bits, broken down for clarity):
	QR     uint8 // QR is a 1-bit field: 0 for a query, 1 for a response.
	OPCODE uint8 // OPCODE is a 4-bit field that specifies the kind of query in this message.
	// (e.g., 0 for a standard query (QUERY)).
	AA uint8 // AA (Authoritative Answer) is a 1-bit field valid in responses.
	// It specifies that the responding name server is an authority for the domain name in question section.
	TC uint8 // TC (Truncation) is a 1-bit field specifying that this message was truncated
	// due to length greater than that permitted on the transmission channel.
	RD uint8 // RD (Recursion Desired) is a 1-bit field. If set in a query, it directs the
	// name server to pursue the query recursively.
	RA uint8 // RA (Recursion Available) is a 1-bit field set or cleared in a response
	// to denote whether recursive query support is available in the name server.
	Z     uint8 // Z is a 3-bit field reserved for future use. Must be zero in all queries and responses.
	RCODE RCode // RCODE is a 4-bit response code field. Set as part of responses.
	// (e.g., 0 for NoError, 3 for NXDomain).

	QDCOUNT uint16 // QDCOUNT is an unsigned 16-bit integer specifying the number of entries in the question section.
	ANCOUNT uint16 // ANCOUNT is an unsigned 16-bit integer specifying the number of resource records in the answer section.
	NSCOUNT uint16 // NSCOUNT is an unsigned 16-bit integer specifying the number of name server resource records in the authority records section.
	ARCOUNT uint16 // ARCOUNT is an unsigned 16-bit integer specifying the number of resource records in the additional records section.
}

// DNSQuestion defines the structure of a question in a DNS message.
// This section carries the query for the name server: what domain name, type, and class of data is requested.
type DNSQuestion struct {
	Name string // Name (QNAME) is a domain name represented as a sequence of labels, where each label
	// consists of a length octet followed by that number of octets. The domain name
	// terminates with the zero length octet for the null label of the root.
	Type  DNSRecordType // Type (QTYPE) is a two-octet code which specifies the type of the query (e.g., A, AAAA, MX).
	Class DNSClass      // Class (QCLASS) is a two-octet code that specifies the class of the query (e.g., IN for Internet).
}

// DNSResourceRecord defines the structure of an answer, authority, or additional record in a DNS message.
// These records carry the data requested or related information.
type DNSResourceRecord struct {
	Name  string        // Name is the domain name to which this resource record pertains.
	Type  DNSRecordType // Type specifies the meaning of the data in the RDATA field (e.g., A, MX).
	Class DNSClass      // Class specifies the class of the data in the RDATA field (e.g., IN).
	TTL   uint32        // TTL (Time To Live) is a 32-bit unsigned integer that specifies the time interval (in seconds)
	// that the resource record may be cached before it should be discarded.
	RDLength uint16 // RDLength is an unsigned 16-bit integer that specifies the length in octets of the RDATA field.
	RData    []byte // RData is a variable-length string of octets that describes the resource.
	// The format of this information varies according to the TYPE and CLASS of the resource record.
}

// DNSMessage encapsulates an entire DNS message, including its header and all sections
// (Questions, Answers, Authorities, Additionals).
type DNSMessage struct {
	Header      DNSHeader           // The header for this DNS message.
	Questions   []DNSQuestion       // The question section.
	Answers     []DNSResourceRecord // The answer section, carrying RRs that answer the question.
	Authorities []DNSResourceRecord // The authority section, pointing to authoritative name servers.
	Additionals []DNSResourceRecord // The additional section, holding RRs related to other sections but not strictly part of the answer.
}
