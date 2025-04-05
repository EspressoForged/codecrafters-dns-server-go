package main

import (
	"fmt"
	"net"
)

// Ensures gofmt doesn't remove the "net" import in stage 1 (feel free to remove this!)
// var _ = net.ListenUDP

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

		// var domain_buf_len = 0
		// var index = 12

		// Create an empty response
		// response := []byte{}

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
		// name
		question := []byte("\x0ccodecrafters\x02io\x00")
		// type
		question = append(question, 0x00)
		question = append(question, 0x01)
		// class
		question = append(question, 0x00)
		question = append(question, 0x01)

		/*
			answer section
		*/
		// name
		answer := []byte("\x0ccodecrafters\x02io\x00")
		// type
		answer = append(answer, 0x00)
		answer = append(answer, 0x01)
		// class
		answer = append(answer, 0x00)
		answer = append(answer, 0x01)
		// ttl
		answer = append(answer, 0x00)
		answer = append(answer, 0x00)
		answer = append(answer, 0x00)
		answer = append(answer, 0x17)
		// length
		answer = append(answer, 0x00)
		answer = append(answer, 0x04)
		// data
		answer = append(answer, 0x08)
		answer = append(answer, 0x08)
		answer = append(answer, 0x08)
		answer = append(answer, 0x08)

		response := append(append(header, question...), answer...)

		_, err = udpConn.WriteToUDP(response, source)
		if err != nil {
			fmt.Println("Failed to send response:", err)
		}
	}
}
