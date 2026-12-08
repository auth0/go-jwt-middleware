package jwtmiddleware

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/auth0/go-jwt-middleware/v3/validator"
)

type recordedLog struct {
	msg  string
	args []any
}

// recordingLogger records debug messages so tests can assert on them.
type recordingLogger struct {
	debug []recordedLog
}

func (l *recordingLogger) Debug(msg string, args ...any) {
	l.debug = append(l.debug, recordedLog{msg: msg, args: args})
}
func (l *recordingLogger) Info(string, ...any)  {}
func (l *recordingLogger) Warn(string, ...any)  {}
func (l *recordingLogger) Error(string, ...any) {}

func TestReconstructRequestURLWithLogger_LogsIgnoredValues(t *testing.T) {
	tests := []struct {
		name       string
		header     string
		value      string
		config     *TrustedProxyConfig
		wantHeader string
	}{
		{"X-Forwarded-Host", "X-Forwarded-Host", "api.example.com/x?", &TrustedProxyConfig{TrustXForwardedHost: true}, "X-Forwarded-Host"},
		{"X-Forwarded-Proto", "X-Forwarded-Proto", "ftp", &TrustedProxyConfig{TrustXForwardedProto: true}, "X-Forwarded-Proto"},
		{"X-Forwarded-Prefix", "X-Forwarded-Prefix", "/x?", &TrustedProxyConfig{TrustXForwardedPrefix: true}, "X-Forwarded-Prefix"},
		{"Forwarded host", "Forwarded", "host=\"api.example.com/x?\"", &TrustedProxyConfig{TrustForwarded: true}, "Forwarded host"},
		{"Forwarded proto", "Forwarded", "proto=ftp", &TrustedProxyConfig{TrustForwarded: true}, "Forwarded proto"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			logger := &recordingLogger{}
			req := httptest.NewRequest(http.MethodGet, "http://backend:8080/resource", nil)
			req.Header.Set(tt.header, tt.value)

			reconstructRequestURL(req, tt.config, logger)

			require.Len(t, logger.debug, 1)
			assert.Equal(t, "ignoring invalid forwarded header value", logger.debug[0].msg)
			assert.Equal(t, []any{"header", tt.wantHeader, "value", logger.debug[0].args[3]}, logger.debug[0].args)
		})
	}

	t.Run("nothing is logged for valid values", func(t *testing.T) {
		logger := &recordingLogger{}
		req := httptest.NewRequest(http.MethodGet, "http://backend:8080/resource", nil)
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("X-Forwarded-Host", "api.example.com")
		req.Header.Set("X-Forwarded-Prefix", "/api")

		reconstructRequestURL(req, &TrustedProxyConfig{
			TrustXForwardedProto: true, TrustXForwardedHost: true, TrustXForwardedPrefix: true,
		}, logger)

		assert.Empty(t, logger.debug)
	})

	t.Run("a nil logger is allowed", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://backend:8080/resource", nil)
		req.Header.Set("X-Forwarded-Host", "api.example.com/x?")

		assert.NotPanics(t, func() {
			reconstructRequestURL(req, &TrustedProxyConfig{TrustXForwardedHost: true}, nil)
		})
	})
}

// TestCheckJWT_DPoPBehindTrustedProxy sends signed DPoP requests through the whole middleware
// to check that forwarded headers cannot change which part of the URL a proof is compared with.
func TestCheckJWT_DPoPBehindTrustedProxy(t *testing.T) {
	const (
		issuer   = "https://issuer.example.com/"
		audience = "proxy-test-audience"
	)
	secret := []byte("proxy-test-secret-proxy-test-secret")

	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := jwk.Import(privateKey)
	require.NoError(t, err)
	jkt, err := key.Thumbprint(crypto.SHA256)
	require.NoError(t, err)

	accessToken := func() string {
		tok := jwt.New()
		require.NoError(t, tok.Set(jwt.IssuerKey, issuer))
		require.NoError(t, tok.Set(jwt.AudienceKey, audience))
		require.NoError(t, tok.Set(jwt.SubjectKey, "user123"))
		require.NoError(t, tok.Set(jwt.IssuedAtKey, time.Now().Add(-time.Minute)))
		require.NoError(t, tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
		require.NoError(t, tok.Set("cnf", map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(jkt)}))
		signed, signErr := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), secret))
		require.NoError(t, signErr)
		return string(signed)
	}()

	proofFor := func(t *testing.T, htu string) string {
		t.Helper()
		athSum := sha256.Sum256([]byte(accessToken))
		proof := jwt.New()
		require.NoError(t, proof.Set(jwt.JwtIDKey, "jti-"+htu))
		require.NoError(t, proof.Set("htm", http.MethodGet))
		require.NoError(t, proof.Set("htu", htu))
		require.NoError(t, proof.Set(jwt.IssuedAtKey, time.Now()))
		require.NoError(t, proof.Set("ath", base64.RawURLEncoding.EncodeToString(athSum[:])))
		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.TypeKey, "dpop+jwt"))
		require.NoError(t, headers.Set(jws.JWKKey, key))
		signed, signErr := jwt.Sign(proof, jwt.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
		require.NoError(t, signErr)
		return string(signed)
	}

	newHandler := func(t *testing.T, proxy *TrustedProxyConfig) http.Handler {
		t.Helper()
		v, vErr := validator.New(
			validator.WithKeyFunc(func(context.Context) (any, error) { return secret, nil }),
			validator.WithAlgorithm(validator.HS256),
			validator.WithIssuer(issuer),
			validator.WithAudience(audience),
		)
		require.NoError(t, vErr)
		m, mErr := New(WithValidator(v), WithTrustedProxies(proxy))
		require.NoError(t, mErr)
		return m.CheckJWT(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
	}

	allTrusted := &TrustedProxyConfig{
		TrustForwarded:        true,
		TrustXForwardedProto:  true,
		TrustXForwardedHost:   true,
		TrustXForwardedPrefix: true,
	}

	tests := []struct {
		name       string
		proxy      *TrustedProxyConfig
		target     string
		headers    map[string]string
		proofHTU   string
		wantStatus int
	}{
		{
			name:       "forwarded scheme, host and prefix are used",
			proxy:      allTrusted,
			target:     "http://backend:8080/users?page=1",
			headers:    map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "api.example.com", "X-Forwarded-Prefix": "/api/v1"},
			proofHTU:   "https://api.example.com/api/v1/users",
			wantStatus: http.StatusOK,
		},
		{
			name:       "RFC 7239 Forwarded header is used",
			proxy:      allTrusted,
			target:     "http://backend:8080/users?page=1",
			headers:    map[string]string{"Forwarded": "proto=https;host=api.example.com"},
			proofHTU:   "https://api.example.com/users",
			wantStatus: http.StatusOK,
		},
		{
			name:       "scheme injection through X-Forwarded-Proto cannot hide the path",
			proxy:      &TrustedProxyConfig{TrustXForwardedProto: true},
			target:     "http://api.example.com/other",
			headers:    map[string]string{"X-Forwarded-Proto": "https://api.example.com/admin?"},
			proofHTU:   "https://api.example.com/admin",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "scheme injection through Forwarded cannot hide the path",
			proxy:      &TrustedProxyConfig{TrustForwarded: true},
			target:     "http://api.example.com/other",
			headers:    map[string]string{"Forwarded": "proto=\"https://api.example.com/admin#\""},
			proofHTU:   "https://api.example.com/admin",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "host injection through X-Forwarded-Host cannot hide the path",
			proxy:      &TrustedProxyConfig{TrustXForwardedHost: true, TrustXForwardedProto: true},
			target:     "http://backend:8080/other",
			headers:    map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "api.example.com/admin?"},
			proofHTU:   "https://api.example.com/admin",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "prefix injection through X-Forwarded-Prefix cannot hide the path",
			proxy:      &TrustedProxyConfig{TrustXForwardedPrefix: true},
			target:     "http://backend:8080/other",
			headers:    map[string]string{"X-Forwarded-Prefix": "/admin?"},
			proofHTU:   "http://backend:8080/admin",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "proof for another path is still rejected",
			proxy:      allTrusted,
			target:     "http://backend:8080/users?page=1",
			headers:    map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "api.example.com"},
			proofHTU:   "https://api.example.com/other",
			wantStatus: http.StatusBadRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tt.target, nil)
			req.Header.Set("Authorization", "DPoP "+accessToken)
			req.Header.Set("DPoP", proofFor(t, tt.proofHTU))
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}

			w := httptest.NewRecorder()
			newHandler(t, tt.proxy).ServeHTTP(w, req)

			assert.Equal(t, tt.wantStatus, w.Code, w.Body.String())
		})
	}
}
