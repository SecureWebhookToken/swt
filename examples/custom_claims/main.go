package main

import (
	"fmt"
	"log/slog"
	"time"

	"github.com/SecureWebhookToken/swt"
	"github.com/golang-jwt/jwt/v5"
)

// WARNING: This is a weak secret for demonstration purposes only!
// In production, use a strong, randomly generated secret key.
// Generate one with: openssl rand -base64 32
var secretKey = []byte("INSECURE-EXAMPLE-SECRET-DO-NOT-USE-IN-PRODUCTION")

type CustomClaims struct {
	Foo string `json:"foo"`
	swt.WebhookClaims
}

func main() {
	cc := &CustomClaims{
		Foo: "bar",
		WebhookClaims: swt.NewWebhookClaims(
			"me",
			"foo-bar.test",
		),
	}

	token, err := swt.NewWithClaims(cc,
		swt.WithSubject("testing"),
		swt.WithExpiresAt(time.Now().Add(15*time.Minute)),
	)
	if err != nil {
		slog.Error("failed to create token", "error", err)
		return
	}

	tokenStr, err := token.SignedString(secretKey)
	if err != nil {
		slog.Error("token signing failed", "error", err)
		return
	}

	analyseToken(tokenStr, &CustomClaims{})
}

func analyseToken(tokenStr string, claims swt.Claims) {
	if claims == nil {
		claims = &swt.WebhookClaims{}
	}

	p := jwt.NewParser()
	t, parts, err := p.ParseUnverified(tokenStr, claims)
	if err != nil {
		slog.Error("parsing token failed", "error", err)
		return
	}

	slog.Info(fmt.Sprintf("Token string: %s", tokenStr))
	slog.Info(fmt.Sprintf("Claims: %#v", t.Claims))

	for i := 0; i < len(parts)-1; i++ {
		data, err := p.DecodeSegment(parts[i])
		if err != nil {
			slog.Error("decoding segment failed", "error", err)
		}
		if i == 0 {
			slog.Info(fmt.Sprintf(" Header: %s", data))
		}

		if i == 1 {
			slog.Info(fmt.Sprintf("Payload: %s", data))
		}
	}

	token, err := swt.ParseWithClaims(tokenStr, &CustomClaims{}, secretKey)
	if err != nil {
		slog.Error("swt parsing failed", "error", err)
		return
	}

	slog.Info(fmt.Sprintf("\nToken:\n%s", token))
}
