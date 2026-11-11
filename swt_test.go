package swt_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/SecureWebhookToken/swt"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
)

var (
	secretKey = []byte("topSecret")
	now       = time.Now()
)

const (
	issuer = "securewebhooktoken.github.io"
)

func init() {
	// Disable default logging with slog
	// slog.SetDefault(slog.New(slogscope.NewNilHandler()))
}

func TestNew(t *testing.T) {
	hash := swt.NewHashFromString("sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
	tests := []struct {
		name  string
		event string
		hash  *swt.Hash
		want  swt.Webhook
	}{
		{
			"Create new SecureWebhookToken with data",
			"user.create",
			hash,
			swt.Webhook{
				Event: "user.create",
				Hash:  hash,
			},
		},
		{
			"Create new SecureWebhookToken with empty event",
			"",
			hash,
			swt.Webhook{
				Event: "",
				Hash:  hash,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.New(issuer, tt.event, tt.hash)
			assert.NoError(t, err)
			assert.Equal(t, tt.want, got.Webhook())
		})
	}
}

func TestNewWithClaims(t *testing.T) {
	tests := []struct {
		name   string
		claims swt.Claims
		want   *swt.SecureWebhookToken
		panics bool
	}{
		{
			name:   "Create new SecureWebhookToken without claims",
			claims: nil,
			panics: true,
		},
		{
			name: "Create new SecureWebhookToken with claims",
			claims: &swt.WebhookClaims{
				Webhook: swt.Webhook{},
				RegisteredClaims: jwt.RegisteredClaims{
					ID: "test",
				},
			},
			panics: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.NewWithClaims(tt.claims)
			if tt.panics {
				assert.Error(t, err)
				assert.Nil(t, got)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, got)
				assert.Equal(t, tt.claims, got.Claims())
			}
		})
	}
}

func TestSecureWebhookToken_SignedString(t *testing.T) {
	hash := swt.NewHashFromString("sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")
	signingKey := []byte("test")
	tests := []struct {
		name    string
		swt     *swt.SecureWebhookToken
		want    bool
		wantErr error
	}{
		{
			name: "Valid token",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New(issuer, "user.create", hash)
				return t
			}(),
			want:    true,
			wantErr: nil,
		},
		{
			name: "Invalid token: with missing issuer",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New("", "user.create", hash)
				return t
			}(),
			want:    false,
			wantErr: jwt.ErrTokenInvalidIssuer,
		},
		{
			name: "Invalid token: with missing event",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New(issuer, "", hash)
				return t
			}(),
			want:    false,
			wantErr: jwt.ErrTokenInvalidClaims,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.swt.SignedString(signingKey)
			if err == nil {
				assert.NotEmpty(t, got)
			}
			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestSecureWebhookToken_Validate(t *testing.T) {
	tests := []struct {
		name    string
		swt     *swt.SecureWebhookToken
		wantErr error
	}{
		{
			name: "Validation successful",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New(issuer, "user.create", nil)
				return t
			}(),
			wantErr: nil,
		},
		{
			name: "Validation failed: missing event",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New(issuer, "", nil)
				return t
			}(),
			wantErr: jwt.ErrTokenInvalidClaims,
		},
		{
			name: "Verification failed: invalid issuer",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.New("", "user.create", nil)
				return t
			}(),
			wantErr: jwt.ErrTokenInvalidIssuer,
		},
		{
			name: "Validation failed: missing exp",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.NewWithClaims(&swt.WebhookClaims{
					Webhook: swt.Webhook{Event: "test"},
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    "me",
						Subject:   "",
						Audience:  nil,
						ExpiresAt: nil,
						NotBefore: jwt.NewNumericDate(time.Now()),
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ID:        "1",
					},
				})
				return t
			}(),
			wantErr: jwt.ErrTokenRequiredClaimMissing,
		},
		{
			name: "Validation failed: missing nbf",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.NewWithClaims(&swt.WebhookClaims{
					Webhook: swt.Webhook{Event: "test"},
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    "me",
						Subject:   "",
						Audience:  nil,
						ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
						NotBefore: nil,
						IssuedAt:  jwt.NewNumericDate(time.Now()),
						ID:        "1",
					},
				})
				return t
			}(),
			wantErr: jwt.ErrTokenRequiredClaimMissing,
		},
		{
			name: "Validation failed: invalid subject",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.NewWithClaims(&swt.WebhookClaims{
					Webhook: swt.Webhook{Event: "test"},
					RegisteredClaims: jwt.RegisteredClaims{
						Issuer:    issuer,
						Subject:   "wrong_subject",
						Audience:  nil,
						ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
						NotBefore: jwt.NewNumericDate(now),
						IssuedAt:  jwt.NewNumericDate(now),
						ID:        uuid.NewString(),
					},
				})
				return t
			}(),
			wantErr: nil,
		},
		{
			name: "Validation failed: invalid id",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.NewWithClaims(&swt.WebhookClaims{
					Webhook: swt.Webhook{Event: "send.test"},
					RegisteredClaims: jwt.RegisteredClaims{
						ID:        "",
						Issuer:    issuer,
						Audience:  nil,
						ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
						NotBefore: jwt.NewNumericDate(now),
						IssuedAt:  jwt.NewNumericDate(now),
					},
				})
				return t
			}(),
			wantErr: jwt.ErrTokenInvalidId,
		},
		{
			name: "Validation failed: missing iat",
			swt: func() *swt.SecureWebhookToken {
				t, _ := swt.NewWithClaims(&swt.WebhookClaims{
					Webhook: swt.Webhook{Event: "send.test"},
					RegisteredClaims: jwt.RegisteredClaims{
						ID:        "WRONG_UUID",
						Issuer:    issuer,
						Audience:  nil,
						ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
						NotBefore: jwt.NewNumericDate(now),
						IssuedAt:  nil,
					},
				})
				return t
			}(),
			wantErr: fmt.Errorf("%w: iat", jwt.ErrTokenRequiredClaimMissing),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.swt.Validate()
			if tt.wantErr == nil {
				assert.Nil(t, got)
			} else {
				assert.ErrorContains(t, got, tt.wantErr.Error())
			}
		})
	}
}

func TestParse(t *testing.T) {
	validToken, _ := swt.New(issuer, "user.create", nil)
	validTokenStr, _ := validToken.SignedString(secretKey)

	invalidToken, _ := swt.New(issuer, "user.create", nil)
	invalidTokenStr, _ := invalidToken.SignedString([]byte("different_key"))

	jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{Issuer: "me", IssuedAt: jwt.NewNumericDate(time.Now()), NotBefore: jwt.NewNumericDate(time.Now()), ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour))})
	jwtTokenInvalidHeaderClaimStr, err := jwtToken.SignedString(secretKey)
	if err != nil {
		t.Fatal(err)
	}
	jwtToken = jwt.NewWithClaims(
		jwt.SigningMethodHS256,
		swt.WebhookClaims{
			Webhook: swt.Webhook{
				Event: "ping",
			},
			RegisteredClaims: jwt.RegisteredClaims{
				Issuer:    "me",
				ID:        "1234-1234-1234-1234",
				IssuedAt:  jwt.NewNumericDate(time.Now()),
				NotBefore: jwt.NewNumericDate(time.Now()),
				ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
			},
		})
	jwtToken.Header["typ"] = "SWT"
	jwtInvalidSecureWebhookTokenStr, err := jwtToken.SignedString(secretKey)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		tokenStr string
		want     *swt.SecureWebhookToken
		wantErr  error
	}{
		{
			name:     "Valid token",
			tokenStr: validTokenStr,
		},
		{
			name:     "Invalid token: invalid signature",
			tokenStr: invalidTokenStr,
			wantErr:  jwt.ErrSignatureInvalid,
		},
		{
			name:     "Invalid token: SecureWebhookToken has an invalid claim",
			tokenStr: jwtTokenInvalidHeaderClaimStr,
			wantErr:  jwt.ErrTokenInvalidClaims,
		},
		{
			name:     "Invalid token: not a SecureWebhookToken",
			tokenStr: jwtInvalidSecureWebhookTokenStr,
			wantErr:  swt.ErrInvalidHeaderClaim, // jwt.ErrTokenInvalidClaims, //
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.Parse(tt.tokenStr, secretKey)
			if err == nil {
				assert.Equal(t, true, got.Valid())
			} else {
				assert.Nil(t, got)
				assert.ErrorIs(t, err, tt.wantErr)
			}
		})
	}
}

func TestNewHandlerFuncWithPOSTRequest(t *testing.T) {
	tests := []struct {
		name               string
		requestType        string
		hash               string
		hashAlg            string
		data               []byte
		expectedHTTPStatus int
		handlerOpts        *swt.HandlerOptions
	}{
		{
			name:               "empty body",
			requestType:        http.MethodPost,
			hash:               "",
			data:               []byte{},
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "not empty body",
			requestType:        http.MethodPost,
			hash:               "sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "HEAD request not allowed",
			requestType:        http.MethodHead,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "GET request not allowed",
			requestType:        http.MethodGet,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "PUT request not allowed",
			requestType:        http.MethodPut,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "PATCH request not allowed",
			requestType:        http.MethodPatch,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "DELETE request not allowed",
			requestType:        http.MethodDelete,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "OPTIONS request not allowed",
			requestType:        http.MethodOptions,
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusMethodNotAllowed,
		},
		{
			name:               "valid sha-256 hash",
			requestType:        http.MethodPost,
			hash:               "sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "valid SHA-384 hash",
			requestType:        http.MethodPost,
			hash:               "sha-384:768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0a9",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "valid sha-512 hash",
			requestType:        http.MethodPost,
			hash:               "sha-512:ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "valid sha3-256 hash",
			requestType:        http.MethodPost,
			hash:               "sha3-256:36f028580bb02cc8272a9a020f4200e346e276ae664e45ee80745574e2f5ab80",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "valid sha3-384 hash",
			requestType:        http.MethodPost,
			hash:               "sha3-384:e516dabb23b6e30026863543282780a3ae0dccf05551cf0295178d7ff0f1b41eecb9db3ff219007c4e097260d58621bd",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "valid sha3-512 hash",
			requestType:        http.MethodPost,
			hash:               "sha3-512:9ece086e9bac491fac5c1d1046ca11d737b92a2b2ebd93f005d7b710110c0a678288166e7fbe796883a4f2e9b3ca9f484f521d0ce464345cc1aec96779149c14",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusNoContent,
		},
		{
			name:               "invalid content hash",
			requestType:        http.MethodPost,
			hash:               "sha-384:768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0b9",
			data:               []byte("test"),
			expectedHTTPStatus: http.StatusBadRequest,
		},
		{
			name:               "max body size reached",
			requestType:        http.MethodPost,
			hash:               "sha3-256:36f028580bb02cc8272a9a020f4200e346e276ae664e45ee80745574e2f5ab80",
			data:               []byte("test"),
			handlerOpts:        &swt.HandlerOptions{MaxBodySize: 3},
			expectedHTTPStatus: http.StatusBadRequest,
		},
		{
			name:        "invalid: hash present but empty body",
			requestType: http.MethodPost,
			hash:        "sha-256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
			data:        []byte{},
			// This is tricky: if we use swt.New it might not add the hash if data is empty.
			// But the test manually sets the hash.
			expectedHTTPStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h *swt.Hash
			if tt.hash != "" {
				h = swt.NewHashFromString(tt.hash)
			}
			token, err := swt.New(issuer, "send.nothing", h)
			assert.NoError(t, err)
			tokenStr, err := token.SignedString(secretKey)
			assert.Nil(t, err)

			handleFn := func(token *swt.SecureWebhookToken, reqData []byte) error {
				assert.Equal(t, "send.nothing", token.Webhook().Event)
				assert.Equal(t, tt.data, reqData)
				if tt.hash != "" {
					assert.Equal(t, tt.hash, token.Webhook().Hash.String())
				} else {
					assert.Nil(t, token.Webhook().Hash)
				}
				return nil
			}

			handler, err := swt.NewHandlerFunc(secretKey, handleFn, tt.handlerOpts)
			assert.NoError(t, err)

			buf := bytes.NewBuffer(tt.data)

			req := httptest.NewRequest(tt.requestType, "http://example.com", buf)
			req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", tokenStr))

			w := httptest.NewRecorder()
			handler(w, req)

			res := w.Result()
			body, err := io.ReadAll(res.Body)
			if err != nil {
				t.Fatal(err)
			}
			assert.Empty(t, string(body))
			assert.Equal(t, tt.expectedHTTPStatus, res.StatusCode)
		})
	}
}

func TestParseWithContext(t *testing.T) {
	validToken, _ := swt.New(issuer, "user.create", nil)
	validTokenStr, _ := validToken.SignedString(secretKey)

	tests := []struct {
		name     string
		ctx      context.Context
		tokenStr string
		wantErr  bool
		errType  error
	}{
		{
			name:     "Valid token with active context",
			ctx:      context.Background(),
			tokenStr: validTokenStr,
			wantErr:  false,
		},
		{
			name:     "Cancelled context",
			ctx:      func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }(),
			tokenStr: validTokenStr,
			wantErr:  true,
			errType:  context.Canceled,
		},
		{
			name: "Timeout context",
			ctx: func() context.Context {
				ctx, cancel := context.WithTimeout(context.Background(), 0)
				defer cancel()
				return ctx
			}(),
			tokenStr: validTokenStr,
			wantErr:  true,
			errType:  context.DeadlineExceeded,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.ParseWithContext(tt.ctx, tt.tokenStr, secretKey)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errType != nil {
					assert.ErrorIs(t, err, tt.errType)
				}
				assert.Nil(t, got)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, got)
				assert.True(t, got.Valid())
			}
		})
	}
}

func TestParseWithClaimsContext(t *testing.T) {
	validToken, _ := swt.New(issuer, "user.create", nil)
	validTokenStr, _ := validToken.SignedString(secretKey)

	tests := []struct {
		name     string
		ctx      context.Context
		tokenStr string
		claims   swt.Claims
		wantErr  bool
		errType  error
	}{
		{
			name:     "Valid token with active context",
			ctx:      context.Background(),
			tokenStr: validTokenStr,
			claims:   &swt.WebhookClaims{},
			wantErr:  false,
		},
		{
			name:     "Cancelled context",
			ctx:      func() context.Context { ctx, cancel := context.WithCancel(context.Background()); cancel(); return ctx }(),
			tokenStr: validTokenStr,
			claims:   &swt.WebhookClaims{},
			wantErr:  true,
			errType:  context.Canceled,
		},
		{
			name: "Timeout context",
			ctx: func() context.Context {
				ctx, cancel := context.WithTimeout(context.Background(), 0)
				defer cancel()
				return ctx
			}(),
			tokenStr: validTokenStr,
			claims:   &swt.WebhookClaims{},
			wantErr:  true,
			errType:  context.DeadlineExceeded,
		},
		{
			name:     "Nil claims",
			ctx:      context.Background(),
			tokenStr: validTokenStr,
			claims:   nil,
			wantErr:  true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.ParseWithClaimsContext(tt.ctx, tt.tokenStr, tt.claims, secretKey)
			if tt.wantErr {
				assert.Error(t, err)
				if tt.errType != nil {
					assert.ErrorIs(t, err, tt.errType)
				}
				assert.Nil(t, got)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, got)
				assert.True(t, got.Valid())
			}
		})
	}
}

func TestNewHash(t *testing.T) {
	testData := []byte("test")

	tests := []struct {
		name    string
		alg     string
		data    []byte
		wantErr bool
		wantAlg string
	}{
		{
			name:    "SHA-256 (default)",
			alg:     "",
			data:    testData,
			wantAlg: "sha-256",
		},
		{
			name:    "SHA-256 (explicit)",
			alg:     "sha-256",
			data:    testData,
			wantAlg: "sha-256",
		},
		{
			name:    "SHA-384",
			alg:     "sha-384",
			data:    testData,
			wantAlg: "sha-384",
		},
		{
			name:    "SHA-512",
			alg:     "sha-512",
			data:    testData,
			wantAlg: "sha-512",
		},
		{
			name:    "SHA3-256",
			alg:     "sha3-256",
			data:    testData,
			wantAlg: "sha3-256",
		},
		{
			name:    "SHA3-384",
			alg:     "sha3-384",
			data:    testData,
			wantAlg: "sha3-384",
		},
		{
			name:    "SHA3-512",
			alg:     "sha3-512",
			data:    testData,
			wantAlg: "sha3-512",
		},
		{
			name:    "Unsupported algorithm",
			alg:     "md5",
			data:    testData,
			wantErr: true,
		},
		{
			name:    "Nil data",
			alg:     "sha-256",
			data:    nil,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.NewHash(tt.alg, tt.data)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Nil(t, got)
			} else {
				if tt.data == nil {
					assert.NoError(t, err)
					assert.Nil(t, got)
				} else {
					assert.NoError(t, err)
					assert.NotNil(t, got)
					assert.Equal(t, tt.wantAlg, got.Algorithm())
					assert.NotEmpty(t, got.Sum())
				}
			}
		})
	}
}

func TestNewHashFromString(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		wantAlg    string
		wantSum    string
		wantString string
	}{
		{
			name:       "Valid SHA-256 hash",
			input:      "sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			wantAlg:    "sha-256",
			wantSum:    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
			wantString: "sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
		{
			name:       "Uppercase algorithm name",
			input:      "SHA-256:abc123",
			wantAlg:    "sha-256",
			wantSum:    "abc123",
			wantString: "sha-256:abc123",
		},
		{
			name:       "Empty string",
			input:      "",
			wantAlg:    "",
			wantSum:    "",
			wantString: "",
		},
		{
			name:       "Invalid format (no colon)",
			input:      "sha256abc123",
			wantAlg:    "",
			wantSum:    "",
			wantString: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := swt.NewHashFromString(tt.input)
			assert.NotNil(t, got)
			assert.Equal(t, tt.wantAlg, got.Algorithm())
			assert.Equal(t, tt.wantSum, got.Sum())
			assert.Equal(t, tt.wantString, got.String())
		})
	}
}

func TestHashSum(t *testing.T) {
	testData := []byte("test")

	tests := []struct {
		name     string
		hashAlg  string
		data     []byte
		wantHash string
		wantErr  bool
	}{
		{
			name:     "Default (SHA-256)",
			hashAlg:  "",
			data:     testData,
			wantHash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
		{
			name:     "SHA-256",
			hashAlg:  "sha-256",
			data:     testData,
			wantHash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
		{
			name:     "SHA-384",
			hashAlg:  "sha-384",
			data:     testData,
			wantHash: "768412320f7b0aa5812fce428dc4706b3cae50e02a64caa16a782249bfe8efc4b7ef1ccb126255d196047dfedf17a0a9",
		},
		{
			name:     "SHA-512",
			hashAlg:  "sha-512",
			data:     testData,
			wantHash: "ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff",
		},
		{
			name:     "SHA3-256",
			hashAlg:  "sha3-256",
			data:     testData,
			wantHash: "36f028580bb02cc8272a9a020f4200e346e276ae664e45ee80745574e2f5ab80",
		},
		{
			name:     "SHA3-384",
			hashAlg:  "sha3-384",
			data:     testData,
			wantHash: "e516dabb23b6e30026863543282780a3ae0dccf05551cf0295178d7ff0f1b41eecb9db3ff219007c4e097260d58621bd",
		},
		{
			name:     "SHA3-512",
			hashAlg:  "sha3-512",
			data:     testData,
			wantHash: "9ece086e9bac491fac5c1d1046ca11d737b92a2b2ebd93f005d7b710110c0a678288166e7fbe796883a4f2e9b3ca9f484f521d0ce464345cc1aec96779149c14",
		},
		{
			name:     "Uppercase algorithm name",
			hashAlg:  "SHA-256",
			data:     testData,
			wantHash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		},
		{
			name:    "Unsupported algorithm",
			hashAlg: "md5",
			data:    testData,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := swt.HashSum(tt.hashAlg, tt.data)
			if tt.wantErr {
				assert.Error(t, err)
				assert.Empty(t, got)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tt.wantHash, got)
			}
		})
	}
}

func TestHashMethods(t *testing.T) {
	hash := swt.NewHashFromString("sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")

	t.Run("Algorithm", func(t *testing.T) {
		assert.Equal(t, "sha-256", hash.Algorithm())
	})

	t.Run("Sum", func(t *testing.T) {
		assert.Equal(t, "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", hash.Sum())
	})

	t.Run("String", func(t *testing.T) {
		assert.Equal(t, "sha-256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", hash.String())
	})
}

func TestSecureWebhookTokenAccessorMethods(t *testing.T) {
	// Create a test token
	token, err := swt.New(issuer, "test.event", nil)
	assert.NoError(t, err)

	t.Run("Algorithm", func(t *testing.T) {
		alg := token.Algorithm()
		assert.Equal(t, "HS256", alg)
	})

	t.Run("Claims", func(t *testing.T) {
		claims := token.Claims()
		assert.NotNil(t, claims)
		_, err := claims.GetIssuer()
		assert.NoError(t, err)
	})

	t.Run("ID", func(t *testing.T) {
		id := token.ID()
		assert.NotEmpty(t, id)
	})

	t.Run("Issuer", func(t *testing.T) {
		iss := token.Issuer()
		assert.Equal(t, issuer, iss)
	})

	t.Run("Webhook", func(t *testing.T) {
		wh := token.Webhook()
		assert.Equal(t, "test.event", wh.Event)
	})

	t.Run("Valid - before signing", func(t *testing.T) {
		assert.False(t, token.Valid())
	})

	t.Run("Valid - after parsing", func(t *testing.T) {
		tokenStr, err := token.SignedString(secretKey)
		assert.NoError(t, err)

		parsed, err := swt.Parse(tokenStr, secretKey)
		assert.NoError(t, err)
		assert.True(t, parsed.Valid())
	})

	t.Run("String", func(t *testing.T) {
		str := token.String()
		assert.NotEmpty(t, str)
		assert.Contains(t, str, "header")
		assert.Contains(t, str, "payload")
	})
}

func TestWebhookClaimsMethods(t *testing.T) {
	claims := swt.NewWebhookClaims(issuer, "test.event")

	t.Run("GetID", func(t *testing.T) {
		id, err := claims.GetID()
		assert.NoError(t, err)
		assert.NotEmpty(t, id)
	})

	t.Run("GetWebhook", func(t *testing.T) {
		wh, err := claims.GetWebhook()
		assert.NoError(t, err)
		assert.Equal(t, "test.event", wh.Event)
	})

	t.Run("MapClaims", func(t *testing.T) {
		mc := claims.MapClaims()
		assert.NotNil(t, mc)
		assert.Equal(t, issuer, mc["iss"])
		assert.NotNil(t, mc["webhook"])
		assert.NotNil(t, mc["jti"])
		assert.NotNil(t, mc["exp"])
		assert.NotNil(t, mc["iat"])
		assert.NotNil(t, mc["nbf"])
	})
}

// mockReplayChecker implements ReplayChecker for testing
type mockReplayChecker struct {
	seenIDs map[string]bool
	err     error
}

func (m *mockReplayChecker) CheckAndRecord(ctx context.Context, jti string) error {
	if m.err != nil {
		return m.err
	}
	if m.seenIDs[jti] {
		return fmt.Errorf("duplicate token: %s", jti)
	}
	m.seenIDs[jti] = true
	return nil
}

func TestNewHandlerFuncAdvancedScenarios(t *testing.T) {
	t.Run("Invalid handleFn", func(t *testing.T) {
		_, err := swt.NewHandlerFunc(secretKey, nil, nil)
		assert.Error(t, err)
		assert.ErrorIs(t, err, swt.ErrInvalidTokenHandler)
	})

	t.Run("ReturnErrorDetails option", func(t *testing.T) {
		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, &swt.HandlerOptions{
			ReturnErrorDetails: true,
		})
		assert.NoError(t, err)

		// Test with invalid authorization header
		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "InvalidFormat")
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
		assert.Contains(t, w.Body.String(), "error")
	})

	t.Run("ReplayChecker - accepts new token", func(t *testing.T) {
		token, _ := swt.New(issuer, "test", nil)
		tokenStr, _ := token.SignedString(secretKey)

		replayChecker := &mockReplayChecker{
			seenIDs: make(map[string]bool),
		}

		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, &swt.HandlerOptions{
			ReplayChecker: replayChecker,
		})
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusNoContent, w.Code)
	})

	t.Run("ReplayChecker - rejects duplicate token", func(t *testing.T) {
		token, _ := swt.New(issuer, "test", nil)
		tokenStr, _ := token.SignedString(secretKey)

		replayChecker := &mockReplayChecker{
			seenIDs: make(map[string]bool),
		}

		// First, mark the token as already seen
		jti, _ := token.Claims().GetID()
		replayChecker.seenIDs[jti] = true

		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, &swt.HandlerOptions{
			ReplayChecker: replayChecker,
		})
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("Invalid Authorization header - no Bearer", func(t *testing.T) {
		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, nil)
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Basic dGVzdDp0ZXN0")
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("Invalid token string", func(t *testing.T) {
		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, nil)
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer invalid.token.string")
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("Handler function error", func(t *testing.T) {
		token, _ := swt.New(issuer, "test", nil)
		tokenStr, _ := token.SignedString(secretKey)

		expectedErr := fmt.Errorf("handler error")
		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return expectedErr
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, nil)
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		w := httptest.NewRecorder()
		handler(w, req)

		assert.Equal(t, http.StatusBadRequest, w.Code)
	})

	t.Run("Empty or malformed Bearer token", func(t *testing.T) {
		handleFn := func(token *swt.SecureWebhookToken, data []byte) error {
			return nil
		}

		handler, err := swt.NewHandlerFunc(secretKey, handleFn, nil)
		assert.NoError(t, err)

		// Test empty token after Bearer
		req1 := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req1.Header.Set("Authorization", "Bearer ")
		w1 := httptest.NewRecorder()
		handler(w1, req1)
		assert.Equal(t, http.StatusBadRequest, w1.Code)

		// Test whitespace only token
		req2 := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req2.Header.Set("Authorization", "Bearer    ")
		w2 := httptest.NewRecorder()
		handler(w2, req2)
		assert.Equal(t, http.StatusBadRequest, w2.Code)

		// Test Bearer without space
		req3 := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req3.Header.Set("Authorization", "BearerXYZ")
		w3 := httptest.NewRecorder()
		handler(w3, req3)
		assert.Equal(t, http.StatusBadRequest, w3.Code)
	})

	t.Run("ExpectedIssuer option", func(t *testing.T) {
		token, _ := swt.New("allowed-issuer", "test", nil)
		tokenStr, _ := token.SignedString(secretKey)

		handler, err := swt.NewHandlerFunc(secretKey, func(tok *swt.SecureWebhookToken, d []byte) error {
			return nil
		}, &swt.HandlerOptions{
			ExpectedIssuer: "allowed-issuer",
		})
		assert.NoError(t, err)

		// Matching issuer -> 204
		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		w := httptest.NewRecorder()
		handler(w, req)
		assert.Equal(t, http.StatusNoContent, w.Code)

		// Handler with different expected issuer -> 403 Forbidden
		strictHandler, _ := swt.NewHandlerFunc(secretKey, func(tok *swt.SecureWebhookToken, d []byte) error {
			return nil
		}, &swt.HandlerOptions{
			ExpectedIssuer: "different-issuer",
		})
		w2 := httptest.NewRecorder()
		strictHandler(w2, req)
		assert.Equal(t, http.StatusForbidden, w2.Code)
	})

	t.Run("ExpectedAudience option", func(t *testing.T) {
		token, _ := swt.New(issuer, "test", nil, swt.WithAudience("https://my-service.com/webhook"))
		tokenStr, _ := token.SignedString(secretKey)

		// Matching audience -> 204
		handler, err := swt.NewHandlerFunc(secretKey, func(tok *swt.SecureWebhookToken, d []byte) error {
			assert.Equal(t, []string{"https://my-service.com/webhook"}, tok.Audience())
			return nil
		}, &swt.HandlerOptions{
			ExpectedAudience: "https://my-service.com/webhook",
		})
		assert.NoError(t, err)

		req := httptest.NewRequest(http.MethodPost, "http://example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tokenStr)
		w := httptest.NewRecorder()
		handler(w, req)
		assert.Equal(t, http.StatusNoContent, w.Code)

		// Mismatching audience -> 403 Forbidden per Draft-03 Section 12
		mismatchHandler, _ := swt.NewHandlerFunc(secretKey, func(tok *swt.SecureWebhookToken, d []byte) error {
			return nil
		}, &swt.HandlerOptions{
			ExpectedAudience: "https://other-service.com/webhook",
		})
		w2 := httptest.NewRecorder()
		mismatchHandler(w2, req)
		assert.Equal(t, http.StatusForbidden, w2.Code)
	})

	t.Run("Concurrent handler invocations safety", func(t *testing.T) {
		const numRequests = 25
		var wg sync.WaitGroup
		wg.Add(numRequests)

		handler, err := swt.NewHandlerFunc(secretKey, func(token *swt.SecureWebhookToken, data []byte) error {
			time.Sleep(5 * time.Millisecond)
			wh := token.Webhook()
			if string(data) != wh.Event {
				return fmt.Errorf("payload mismatch: got %s want %s", string(data), wh.Event)
			}
			return nil
		}, nil)
		assert.NoError(t, err)

		for i := 0; i < numRequests; i++ {
			go func(idx int) {
				defer wg.Done()
				eventName := fmt.Sprintf("event-%d", idx)
				payload := []byte(eventName)
				h, _ := swt.NewHash("sha-256", payload)
				tok, _ := swt.New(issuer, eventName, h)
				tokStr, _ := tok.SignedString(secretKey)

				req := httptest.NewRequest(http.MethodPost, "http://example.com", bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer "+tokStr)
				w := httptest.NewRecorder()
				handler(w, req)

				assert.Equal(t, http.StatusNoContent, w.Code)
			}(i)
		}
		wg.Wait()
	})
}

func TestAlgorithmConfusionMitigation(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(t, err)

	// 1. Create a token signed with RS256
	claims := swt.NewWebhookClaims(issuer, "rsa.event")
	rsaToken, err := swt.NewWithClaims(&claims, swt.WithSigningMethod(jwt.SigningMethodRS256))
	assert.NoError(t, err)
	rsaTokenStr, err := rsaToken.SignedString(rsaKey)
	assert.NoError(t, err)

	// Attempt to parse RS256 token using a symmetric []byte key -> MUST FAIL
	_, err = swt.Parse(rsaTokenStr, secretKey)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expected HMAC signing method")

	// 2. Create a token signed with HS256
	hmacToken, err := swt.New(issuer, "hmac.event", nil)
	assert.NoError(t, err)
	hmacTokenStr, err := hmacToken.SignedString(secretKey)
	assert.NoError(t, err)

	// Attempt to parse HS256 token using an RSA public key -> MUST FAIL
	_, err = swt.ParseWithClaims(hmacTokenStr, &swt.WebhookClaims{}, &rsaKey.PublicKey)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expected RSA signing method")
}

func TestMemoryReplayChecker(t *testing.T) {
	t.Run("empty jti returns error", func(t *testing.T) {
		checker := swt.NewMemoryReplayChecker(time.Minute)
		err := checker.CheckAndRecord(context.Background(), "")
		assert.Error(t, err)
	})

	t.Run("accepts unique jti and rejects duplicate", func(t *testing.T) {
		checker := swt.NewMemoryReplayChecker(time.Minute)
		ctx := context.Background()

		err := checker.CheckAndRecord(ctx, "jti-1")
		assert.NoError(t, err)

		err = checker.CheckAndRecord(ctx, "jti-1")
		assert.ErrorIs(t, err, swt.ErrDuplicateToken)

		err = checker.CheckAndRecord(ctx, "jti-2")
		assert.NoError(t, err)
	})

	t.Run("expires entries after ttl", func(t *testing.T) {
		checker := swt.NewMemoryReplayChecker(30 * time.Millisecond)
		ctx := context.Background()

		err := checker.CheckAndRecord(ctx, "jti-temp")
		assert.NoError(t, err)

		err = checker.CheckAndRecord(ctx, "jti-temp")
		assert.ErrorIs(t, err, swt.ErrDuplicateToken)

		time.Sleep(50 * time.Millisecond)

		err = checker.CheckAndRecord(ctx, "jti-temp")
		assert.NoError(t, err)
	})

	t.Run("concurrent access is thread-safe", func(t *testing.T) {
		checker := swt.NewMemoryReplayChecker(time.Minute)
		ctx := context.Background()
		var wg sync.WaitGroup

		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				jti := fmt.Sprintf("concurrent-jti-%d", id)
				err := checker.CheckAndRecord(ctx, jti)
				assert.NoError(t, err)
			}(i)
		}
		wg.Wait()
	})
}

func TestParseWithLeeway(t *testing.T) {
	key := []byte("leeway-test-secret-key-32-bytes!")

	t.Run("expired token within leeway succeeds", func(t *testing.T) {
		claims := swt.NewWebhookClaims("issuer", "event")
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-5 * time.Second))
		jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, &claims)
		jwtToken.Header["typ"] = "SWT"
		signed, err := jwtToken.SignedString(key)
		assert.NoError(t, err)

		// Without leeway -> fails expired
		_, err = swt.Parse(signed, key)
		assert.Error(t, err)

		// With leeway 10s -> succeeds
		parsed, err := swt.Parse(signed, key, swt.WithLeeway(10*time.Second))
		assert.NoError(t, err)
		assert.NotNil(t, parsed)
	})

	t.Run("future nbf within leeway succeeds", func(t *testing.T) {
		claims := swt.NewWebhookClaims("issuer", "event")
		claims.NotBefore = jwt.NewNumericDate(time.Now().Add(5 * time.Second))
		claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(5 * time.Minute))
		jwtToken := jwt.NewWithClaims(jwt.SigningMethodHS256, &claims)
		jwtToken.Header["typ"] = "SWT"
		signed, err := jwtToken.SignedString(key)
		assert.NoError(t, err)

		// Without leeway -> fails not before
		_, err = swt.Parse(signed, key)
		assert.Error(t, err)

		// With leeway 10s -> succeeds
		parsed, err := swt.Parse(signed, key, swt.WithLeeway(10*time.Second))
		assert.NoError(t, err)
		assert.NotNil(t, parsed)
	})
}

func TestHandlerWithKeyProvider(t *testing.T) {
	key1 := []byte("secret-key-number-one-32-bytes!!")
	key2 := []byte("secret-key-number-two-32-bytes!!")

	keyProvider := func(token *jwt.Token) (any, error) {
		if kid, ok := token.Header["kid"].(string); ok {
			switch kid {
			case "key-1":
				return key1, nil
			case "key-2":
				return key2, nil
			}
		}
		return nil, errors.New("unknown key id")
	}

	claims := swt.NewWebhookClaims("auth-server", "key.rotation")
	tok, err := swt.NewWithClaims(&claims, swt.WithHeaderClaim("kid", "key-2"))
	assert.NoError(t, err)

	signedToken, err := tok.SignedString(key2)
	assert.NoError(t, err)

	var handlerExecuted bool
	h, err := swt.NewHandlerFunc(nil, func(token *swt.SecureWebhookToken, data []byte) error {
		handlerExecuted = true
		return nil
	}, &swt.HandlerOptions{
		KeyProvider: keyProvider,
	})
	assert.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/webhook", nil)
	req.Header.Set("Authorization", "Bearer "+signedToken)
	w := httptest.NewRecorder()
	h(w, req)

	assert.Equal(t, http.StatusNoContent, w.Code)
	assert.True(t, handlerExecuted)
}

func TestNewHasher(t *testing.T) {
	algorithms := []string{
		swt.SHA256,
		swt.SHA384,
		swt.SHA512,
		swt.SHA3_256,
		swt.SHA3_384,
		swt.SHA3_512,
	}

	for _, alg := range algorithms {
		t.Run("supported_"+alg, func(t *testing.T) {
			h, err := swt.NewHasher(alg)
			assert.NoError(t, err)
			assert.NotNil(t, h)
		})
	}

	t.Run("unsupported algorithm returns error", func(t *testing.T) {
		h, err := swt.NewHasher("md5")
		assert.ErrorIs(t, err, swt.ErrUnsupportedHashAlgorithm)
		assert.Nil(t, h)
	})
}
