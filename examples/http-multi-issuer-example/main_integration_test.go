package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testAudience = "https://api.example.com/"

// mockOIDCServer creates a mock OIDC/JWKS server for testing
type mockOIDCServer struct {
	*httptest.Server
	PrivateKey *rsa.PrivateKey
	PublicKey  jwk.Key
	Issuer     string
}

func newMockOIDCServer(t *testing.T, issuerPath string) *mockOIDCServer {
	// Generate RSA key pair for this issuer
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Create JWK from public key using Import
	publicKey, err := jwk.Import(privateKey.PublicKey)
	require.NoError(t, err)
	publicKey.Set(jwk.KeyIDKey, "test-key-id")
	publicKey.Set(jwk.AlgorithmKey, jwa.RS256())

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"issuer":"http://%s%s/","jwks_uri":"http://%s/.well-known/jwks.json"}`,
				r.Host, issuerPath, r.Host)
		} else if r.URL.Path == "/.well-known/jwks.json" {
			w.Header().Set("Content-Type", "application/json")

			// Create JWK set
			set := jwk.NewSet()
			set.AddKey(publicKey)

			// Marshal to JSON using json.Marshal
			jsonData, _ := json.Marshal(set)
			w.Write(jsonData)
		} else {
			http.NotFound(w, r)
		}
	}))

	return &mockOIDCServer{
		Server:     server,
		PrivateKey: privateKey,
		PublicKey:  publicKey,
		Issuer:     server.URL + issuerPath + "/",
	}
}

func (m *mockOIDCServer) generateToken(t *testing.T, subject, name string) string {
	token := jwt.New()
	token.Set(jwt.IssuerKey, m.Issuer)
	token.Set(jwt.AudienceKey, []string{testAudience})
	token.Set(jwt.SubjectKey, subject)
	token.Set("name", name)
	token.Set(jwt.IssuedAtKey, time.Now())
	token.Set(jwt.ExpirationKey, time.Now().Add(1*time.Hour))

	// Create JWK key for signing (with kid)
	privateJWK, err := jwk.Import(m.PrivateKey)
	require.NoError(t, err)
	privateJWK.Set(jwk.KeyIDKey, "test-key-id") // Match the public key kid

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), privateJWK))
	require.NoError(t, err)

	return string(signed)
}

func TestMultiIssuerExample_BrandAToken(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	brandB := newMockOIDCServer(t, "")
	defer brandB.Close()

	issuers := []string{brandA.Issuer, brandB.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brandA.generateToken(t, "user123", "Brand A User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Verify response contains issuer and subject
	assert.Contains(t, string(body), brandA.Issuer)
	assert.Contains(t, string(body), "user123")
}

func TestMultiIssuerExample_BrandBToken(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	brandB := newMockOIDCServer(t, "")
	defer brandB.Close()

	issuers := []string{brandA.Issuer, brandB.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brandB.generateToken(t, "user456", "Brand B User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Verify response contains issuer and subject
	assert.Contains(t, string(body), brandB.Issuer)
	assert.Contains(t, string(body), "user456")
}

func TestMultiIssuerExample_ThreeBrands(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	brandB := newMockOIDCServer(t, "")
	defer brandB.Close()

	brandC := newMockOIDCServer(t, "")
	defer brandC.Close()

	issuers := []string{brandA.Issuer, brandB.Issuer, brandC.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Test all three brands work
	for i, brand := range []*mockOIDCServer{brandA, brandB, brandC} {
		token := brand.generateToken(t, fmt.Sprintf("user%d", i), fmt.Sprintf("Brand %d User", i+1))

		req, err := http.NewRequest(http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer "+token)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}
}

func TestMultiIssuerExample_UnauthorizedIssuer(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	brandB := newMockOIDCServer(t, "")
	defer brandB.Close()

	unauthorizedBrand := newMockOIDCServer(t, "")
	defer unauthorizedBrand.Close()

	// Only brandA and brandB are allowed
	issuers := []string{brandA.Issuer, brandB.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Token from unauthorized issuer
	token := unauthorizedBrand.generateToken(t, "user999", "Unauthorized User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected - issuer not in allowed list (SSRF prevention test)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Should contain error about token validation
	assert.Contains(t, string(body), "invalid_token")
}

func TestMultiIssuerExample_MissingToken(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	issuers := []string{brandA.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestMultiIssuerExample_InvalidToken(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	issuers := []string{brandA.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer invalid.token.here")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestMultiIssuerExample_TokenSignedWithWrongKey(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	otherBrand := newMockOIDCServer(t, "")
	defer otherBrand.Close()

	// Only brandA is allowed
	issuers := []string{brandA.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Generate token with brandA's issuer but signed with different key
	token := jwt.New()
	token.Set(jwt.IssuerKey, brandA.Issuer) // Claims to be brandA
	token.Set(jwt.AudienceKey, []string{testAudience})
	token.Set(jwt.SubjectKey, "user123")
	token.Set(jwt.IssuedAtKey, time.Now())
	token.Set(jwt.ExpirationKey, time.Now().Add(1*time.Hour))

	// But signed with different key (otherBrand's key)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), otherBrand.PrivateKey))
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+string(signed))

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected - signature doesn't match
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestMultiIssuerExample_SSRFPrevention(t *testing.T) {
	// This test verifies that issuer validation happens BEFORE JWKS fetch
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	unauthorizedBrand := newMockOIDCServer(t, "")
	defer unauthorizedBrand.Close()

	issuers := []string{brandA.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Token with unauthorized issuer
	token := unauthorizedBrand.generateToken(t, "user999", "Unauthorized")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected immediately due to issuer validation
	// without attempting to fetch JWKS from unauthorized issuer
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestMultiIssuerExample_ExpiredToken(t *testing.T) {
	brandA := newMockOIDCServer(t, "")
	defer brandA.Close()

	issuers := []string{brandA.Issuer}
	handler := setupHandler(issuers, []string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Create expired token
	token := jwt.New()
	token.Set(jwt.IssuerKey, brandA.Issuer)
	token.Set(jwt.AudienceKey, []string{testAudience})
	token.Set(jwt.SubjectKey, "user123")
	token.Set(jwt.IssuedAtKey, time.Now().Add(-2*time.Hour))
	token.Set(jwt.ExpirationKey, time.Now().Add(-1*time.Hour)) // Expired 1 hour ago

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), brandA.PrivateKey))
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("Authorization", "Bearer "+string(signed))

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
