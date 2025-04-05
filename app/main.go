package main

import (
	"fmt"
	"net"
)

func readDomainNames(request []byte) [][]byte {
	labels := make([][]byte, 0)
	i := 12
	label := make([]byte, 0)
	for {
		label = append(label, request[i])
		if request[i] == 0x00 {
			break
		}
		i++
	}
	labels = append(labels, label)
	return labels
}

func main() {
	// You can use print statements as follows for debugging, they'll be visible when running tests.
	fmt.Println("Logs from your program will appear here!")

	// Uncomment this block to pass the first stage
	//
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:2053")
	if err != nil {
		fmt.Println("Failed to resolve UDP address:", err)
		return
	}

	udpConn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		fmt.Println("Failed to bind to address:", err)
		return
	}
	defer udpConn.Close()

	buf := make([]byte, 512)

	for {
		size, source, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			fmt.Println("Error receiving data:", err)
			break
		}

		receivedData := string(buf[:size])
		fmt.Printf("Received %d bytes from %s: %s\n", size, source, receivedData)

		// read qnames
		domain_names := readDomainNames(buf)

		/*
			packet header
		*/
		header := make([]byte, 12)
		// packet identifier
		header[0] = buf[0]
		header[1] = buf[1]
		// codes
		//// QR
		header[2] = buf[2] | 0x80
		//// rcode
		if buf[2]&0x78 != 0 {
			header[3] = 0x04
		} else {
			header[3] = 0x00
		}
		// qdcount
		header[4] = 0x00
		header[5] = 0x01
		// ancount
		header[6] = 0x00
		header[7] = 0x01
		// nscount
		header[8] = 0x00
		header[9] = 0x00
		// arcount
		header[10] = 0x00
		header[11] = 0x00

		/*
			question section
		*/
		domain_name_len := len(domain_names[0])
		question := make([]byte, domain_name_len+4)
		// name
		for i := 0; i < domain_name_len; i++ {
			question[i] = domain_names[0][i]
		}
		// type
		question[domain_name_len] = 0x00
		question[domain_name_len+1] = 0x01
		// class
		question[domain_name_len+2] = 0x00
		question[domain_name_len+3] = 0x01

		/*
			answer section
		*/
		answer := make([]byte, domain_name_len+14)
		// name
		for i := 0; i < domain_name_len; i++ {
			answer[i] = domain_names[0][i]
		}
		// type
		answer[domain_name_len] = 0x00
		answer[domain_name_len+1] = 0x01
		// class
		answer[domain_name_len+2] = 0x00
		answer[domain_name_len+3] = 0x01
		// ttl
		answer[domain_name_len+4] = 0x00
		answer[domain_name_len+5] = 0x00
		answer[domain_name_len+6] = 0x00
		answer[domain_name_len+7] = 0x17
		// length
		answer[domain_name_len+8] = 0x00
		answer[domain_name_len+9] = 0x04
		// data
		answer[domain_name_len+10] = 0x08
		answer[domain_name_len+11] = 0x08
		answer[domain_name_len+12] = 0x08
		answer[domain_name_len+13] = 0x08

		response := append(append(header, question...), answer...)

		_, err = udpConn.WriteToUDP(response, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
