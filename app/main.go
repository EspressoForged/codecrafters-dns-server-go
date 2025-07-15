package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	// Define and parse the --resolver flag.
	resolverAddr := flag.String("resolver", "", "Address of the upstream DNS resolver (e.g., 8.8.8.8:53)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)
	logger.Info("Starting DNS Server...")

	// Create a new server instance.
	server := NewServer(serverListenAddress, *resolverAddr, logger)

	// Create a context that we can cancel to signal shutdown.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // Ensure cancel is called to free resources.

	// Run the server in a separate goroutine so it doesn't block.
	serverErrChan := make(chan error, 1)
	go func() {
		logger.Info("Server goroutine started.")
		serverErrChan <- server.Run(ctx)
	}()

	// Set up a channel to listen for OS signals.
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, syscall.SIGINT, syscall.SIGTERM)

	// Block until we receive a signal or the server exits with an error.
	select {
	case err := <-serverErrChan:
		if err != nil {
			logger.Error("server exited with a fatal error", "error", err)
			os.Exit(1)
		} else {
			logger.Info("Server exited gracefully.")
		}
	case sig := <-stopChan:
		logger.Info("Shutdown signal received: %v. Shutting down server...", sig)

		// Trigger the graceful shutdown.
		if err := server.Shutdown(); err != nil {
			logger.Error("Error during server shutdown: %v", err)
		}

		// Wait for the server goroutine to exit.
		<-serverErrChan
		logger.Info("Server has shut down.")
	}
}
