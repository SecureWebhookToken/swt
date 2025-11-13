package swt_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
	//slog.SetDefault(slog.New(slogscope.NewNilHandler()))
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
					}})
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
					}})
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
			wantErr:  swt.ErrInvalidHeaderClaim, //jwt.ErrTokenInvalidClaims, //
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
			hash:               "sha-256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, err := swt.New(issuer, "send.nothing", swt.NewHashFromString(tt.hash))
			assert.NoError(t, err)
			tokenStr, err := token.SignedString(secretKey)
			assert.Nil(t, err)

			handleFn := func(token *swt.SecureWebhookToken, reqData []byte) error {
				assert.Equal(t, "send.nothing", token.Webhook().Event)
				assert.Equal(t, tt.data, reqData)
				assert.Equal(t, tt.hash, token.Webhook().Hash.String())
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
