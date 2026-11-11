package main

import (
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/SecureWebhookToken/swt"
)

type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

func main() {
	secretKey := []byte("your-secret-key-min-256-bits")

	opts := &swt.HandlerOptions{
		MaxBodySize:        5 * 1024 * 1024,
		ReturnErrorDetails: false, // Don't expose internal errors
	}

	http.HandleFunc("/webhook", customWebhookHandler(secretKey, opts))

	server := &http.Server{
		Addr:              ":8080",
		Handler:           nil,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Println("Webhook server with error handling on :8080")
	if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func handleWebhookWithErrors(token *swt.SecureWebhookToken, body []byte) error {
	webhook := token.Webhook()

	log.Printf("Processing webhook: %s (jti: %s)", webhook.Event, token.ID())

	// Simulate different error scenarios
	switch webhook.Event {
	case "user.created":
		// Successful processing
		log.Printf("User created successfully")
		return nil

	case "payment.failed":
		// Business logic error
		return &WebhookError{
			Code:    "PAYMENT_PROCESSING_ERROR",
			Message: "Payment processing failed",
			Status:  http.StatusUnprocessableEntity,
		}

	case "invalid.event":
		// Unknown event type
		return &WebhookError{
			Code:    "UNKNOWN_EVENT",
			Message: "Event type not supported",
			Status:  http.StatusBadRequest,
		}

	default:
		log.Printf("Processing event: %s", webhook.Event)
		return nil
	}
}

// WebhookError represents a structured webhook processing error
type WebhookError struct {
	Code    string
	Message string
	Status  int
}

func (e *WebhookError) Error() string {
	return e.Message
}

// Custom error handler wrapper
func customWebhookHandler(secretKey []byte, opts *swt.HandlerOptions) http.HandlerFunc {
	baseHandler, _ := swt.NewHandlerFunc(secretKey, handleWebhookWithErrors, opts)

	return func(w http.ResponseWriter, r *http.Request) {
		// Create a custom response writer to capture status
		baseHandler(w, r)

		// Additional logging or monitoring can be added here
	}
}
