package swt

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
)

type tokenContextKeyType struct{}

var tokenContextKey = tokenContextKeyType{}

// ContextWithToken returns a new context with the validated SecureWebhookToken attached.
func ContextWithToken(ctx context.Context, token *SecureWebhookToken) context.Context {
	return context.WithValue(ctx, tokenContextKey, token)
}

// FromContext extracts a SecureWebhookToken from the context, if present.
// Returns the token and true if found, or nil and false otherwise.
func FromContext(ctx context.Context) (*SecureWebhookToken, bool) {
	if ctx == nil {
		return nil, false
	}
	tok, ok := ctx.Value(tokenContextKey).(*SecureWebhookToken)
	return tok, ok && tok != nil
}

// Middleware returns an HTTP middleware function compatible with standard Go HTTP routers
// (e.g., standard library net/http, Chi, Gorilla, Echo, Gin wrappers).
//
// The middleware validates incoming POST requests according to SWT Draft-03 specifications:
//   - Verifies the Authorization Bearer JWT token signature and expiration (with clock skew).
//   - Validates required claims (iss, aud, jti, event).
//   - Protects against replay attacks if opts.ReplayChecker is configured.
//   - Validates the request body payload against the hash claim via streaming verification.
//   - Restores r.Body so subsequent downstream handlers can read the request payload.
//   - Injects the validated *SecureWebhookToken into r.Context() (accessible via FromContext).
//
// If validation fails, an HTTP error response is sent and downstream handlers are NOT called.
func Middleware(secret []byte, opts *HandlerOptions) (func(http.Handler) http.Handler, error) {
	if opts == nil {
		opts = &HandlerOptions{
			MaxBodySize: defaultMaxBodySize,
		}
	}

	if len(secret) == 0 && opts.KeyProvider == nil {
		return nil, ErrMissingSecret
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	logger = logger.With("package", "github.com/SecureWebhookToken/swt")

	sendError := func(w http.ResponseWriter, status int, message string) {
		if opts.ReturnErrorDetails {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
			return
		}
		w.WriteHeader(status)
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, body, ok := validateWebhookRequest(w, r, secret, opts, logger, sendError)
			if !ok {
				return
			}

			// Restore request body so downstream handlers can read it
			r.Body = io.NopCloser(bytes.NewReader(body))

			// Pass token to downstream handlers via request context
			ctx := ContextWithToken(r.Context(), token)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}, nil
}
