package swt_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/SecureWebhookToken/swt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestContextWithTokenAndFromContext(t *testing.T) {
	t.Run("nil context returns false", func(t *testing.T) {
		//nolint:staticcheck // intentional test for nil context defense
		tok, ok := swt.FromContext(nil)
		assert.False(t, ok)
		assert.Nil(t, tok)
	})

	t.Run("empty context returns false", func(t *testing.T) {
		tok, ok := swt.FromContext(context.Background())
		assert.False(t, ok)
		assert.Nil(t, tok)
	})

	t.Run("token found in context", func(t *testing.T) {
		token, err := swt.New("test-issuer", "test.event", nil)
		require.NoError(t, err)

		ctx := swt.ContextWithToken(context.Background(), token)
		extracted, ok := swt.FromContext(ctx)
		assert.True(t, ok)
		assert.Equal(t, token, extracted)
	})
}

func TestMiddlewareCreation(t *testing.T) {
	t.Run("missing secret and key provider fails", func(t *testing.T) {
		mw, err := swt.Middleware(nil, nil)
		assert.ErrorIs(t, err, swt.ErrMissingSecret)
		assert.Nil(t, mw)
	})

	t.Run("valid secret succeeds", func(t *testing.T) {
		mw, err := swt.Middleware([]byte("my-secret-key"), nil)
		assert.NoError(t, err)
		assert.NotNil(t, mw)
	})
}

func TestMiddlewareLifecycle(t *testing.T) {
	secret := []byte("very-secure-secret-key-32-bytes!!")
	payload := []byte(`{"event":"order.completed","amount":99.95}`)

	h, err := swt.NewHash(swt.SHA256, payload)
	require.NoError(t, err)

	token, err := swt.New("payment-gateway", "order.completed", h,
		swt.WithAudience("https://api.example.com/webhooks"),
		swt.WithExpiresAt(time.Now().Add(5*time.Minute)),
	)
	require.NoError(t, err)

	signedToken, err := token.SignedString(secret)
	require.NoError(t, err)

	mw, err := swt.Middleware(secret, &swt.HandlerOptions{
		ExpectedIssuer:   "payment-gateway",
		ExpectedAudience: "https://api.example.com/webhooks",
	})
	require.NoError(t, err)

	var downstreamCalled bool
	var downstreamBody []byte
	var downstreamToken *swt.SecureWebhookToken

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		downstreamCalled = true
		var ok bool
		downstreamToken, ok = swt.FromContext(r.Context())
		if !ok {
			http.Error(w, "token not in context", http.StatusInternalServerError)
			return
		}
		var readErr error
		downstreamBody, readErr = io.ReadAll(r.Body)
		if readErr != nil {
			http.Error(w, "cannot read body", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("processed"))
	}))

	t.Run("valid request passes through, preserves body and token", func(t *testing.T) {
		downstreamCalled = false
		downstreamBody = nil
		downstreamToken = nil

		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+signedToken)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusOK, rec.Code)
		assert.True(t, downstreamCalled)
		assert.Equal(t, payload, downstreamBody)
		assert.NotNil(t, downstreamToken)
		assert.Equal(t, "payment-gateway", downstreamToken.Issuer())
	})

	t.Run("invalid method rejected and downstream not called", func(t *testing.T) {
		downstreamCalled = false

		req := httptest.NewRequest(http.MethodGet, "/webhooks", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusMethodNotAllowed, rec.Code)
		assert.False(t, downstreamCalled)
	})

	t.Run("missing authorization rejected", func(t *testing.T) {
		downstreamCalled = false

		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(payload))
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.False(t, downstreamCalled)
	})

	t.Run("corrupted body rejected", func(t *testing.T) {
		downstreamCalled = false

		tamperedPayload := []byte(`{"event":"order.completed","amount":0.01}`)
		req := httptest.NewRequest(http.MethodPost, "/webhooks", bytes.NewReader(tamperedPayload))
		req.Header.Set("Authorization", "Bearer "+signedToken)

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.False(t, downstreamCalled)
	})
}
