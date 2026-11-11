package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/SecureWebhookToken/swt"
)

func main() {
	// In a real application, you would load these from a .env file
	// or environment variables.
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	secretKey := []byte(os.Getenv("SIGNING_KEY"))
	if len(secretKey) == 0 {
		secretKey = []byte("test") // Fallback for demonstration
	}

	expectedIssuer := os.Getenv("ISSUER")
	if expectedIssuer == "" {
		expectedIssuer = "apperia.de"
	}

	// Configure handler options
	opts := &swt.HandlerOptions{
		MaxBodySize:        10 * 1024 * 1024, // 10MB
		ReturnErrorDetails: true,             // Useful for debugging examples
	}

	// Create the webhook handler
	handler, err := swt.NewHandlerFunc(secretKey, func(token *swt.SecureWebhookToken, data []byte) error {
		// 1. Verify the issuer
		if token.Issuer() != expectedIssuer {
			slog.Warn("Invalid issuer", "got", token.Issuer(), "want", expectedIssuer)
			return fmt.Errorf("invalid issuer")
		}

		// 2. Access webhook claims
		wh := token.Webhook()
		slog.Info("Received webhook", 
			"event", wh.Event, 
			"jti", token.ID(),
			"retry_count", wh.RetryCount)

		// 3. Process the payload data
		if len(data) > 0 {
			slog.Info("Payload data received", "size", len(data), "content", string(data))
		} else {
			slog.Info("Empty payload received (perfectly valid for some events)")
		}

		return nil
	}, opts)

	if err != nil {
		slog.Error("Failed to create handler", "error", err)
		os.Exit(1)
	}

	// Register the handler
	http.Handle("/webhook", handler)

	slog.Info("Secure Webhook Server started", "port", port, "issuer", expectedIssuer)
	
	serverAddr := ":" + port
	server := &http.Server{
		Addr:              serverAddr,
		Handler:           nil,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("Server failed", "error", err)
		os.Exit(1)
	}
}
