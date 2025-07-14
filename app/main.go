package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	fmt.Println("Logs from your program will appear here!")

	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()

	server := NewServer(serverListenAddress, *resolverAddr)

	if err := server.Run(); err != nil {
		fmt.Printf("Fatal: Server runtime error: %v\n", err)
		os.Exit(1)
	}
}
