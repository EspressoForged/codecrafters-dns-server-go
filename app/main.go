package main

import (
	"flag"
	"log"
)

func main() {
	log.Println("Starting DNS Server...")

	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()

	server := NewServer(serverListenAddress, *resolverAddr)

	if err := server.Run(); err != nil {
		log.Fatalf("Fatal: Server runtime error: %v", err)
	}
}
