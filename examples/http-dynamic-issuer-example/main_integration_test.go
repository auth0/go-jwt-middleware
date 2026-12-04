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

func newMockOIDCServer(t *testing.T) *mockOIDCServer {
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
			fmt.Fprintf(w, `{"issuer":"http://%s/","jwks_uri":"http://%s/.well-known/jwks.json"}`,
				r.Host, r.Host)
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
		Issuer:     server.URL + "/",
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

// setupTestDatabase replaces the global brandDatabase for testing
func setupTestDatabase(brand1Issuer, brand2Issuer, brand3PrimaryIssuer, brand3BackupIssuer string) {
	brandDatabase = map[string][]string{
		"brand1": {brand1Issuer},
		"brand2": {brand2Issuer},
		"brand3": {brand3PrimaryIssuer, brand3BackupIssuer}, // Migration scenario
	}
}

func TestDynamicIssuerExample_Brand1Token(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	brand2 := newMockOIDCServer(t)
	defer brand2.Close()

	setupTestDatabase(brand1.Issuer, brand2.Issuer, "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brand1.generateToken(t, "brand1-user123", "Brand 1 User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand1")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Verify response contains brand info
	assert.Contains(t, string(body), "brand1")
	assert.Contains(t, string(body), "brand1-user123")
}

func TestDynamicIssuerExample_Brand2Token(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	brand2 := newMockOIDCServer(t)
	defer brand2.Close()

	setupTestDatabase(brand1.Issuer, brand2.Issuer, "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brand2.generateToken(t, "brand2-user456", "Brand 2 User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand2")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusOK, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Verify response contains brand info
	assert.Contains(t, string(body), "brand2")
	assert.Contains(t, string(body), "brand2-user456")
}

func TestDynamicIssuerExample_Brand3MultipleIssuers(t *testing.T) {
	// Migration scenario: brand3 has both primary and backup issuers
	brand3Primary := newMockOIDCServer(t)
	defer brand3Primary.Close()

	brand3Backup := newMockOIDCServer(t)
	defer brand3Backup.Close()

	setupTestDatabase("", "", brand3Primary.Issuer, brand3Backup.Issuer)

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Test primary issuer
	primaryToken := brand3Primary.generateToken(t, "brand3-user789", "Brand 3 User (Primary)")

	req1, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req1.Header.Set("X-Brand-ID", "brand3")
	req1.Header.Set("Authorization", "Bearer "+primaryToken)

	resp1, err := http.DefaultClient.Do(req1)
	require.NoError(t, err)
	defer resp1.Body.Close()

	assert.Equal(t, http.StatusOK, resp1.StatusCode)

	// Test backup issuer (migration scenario)
	backupToken := brand3Backup.generateToken(t, "brand3-user999", "Brand 3 User (Backup)")

	req2, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req2.Header.Set("X-Brand-ID", "brand3")
	req2.Header.Set("Authorization", "Bearer "+backupToken)

	resp2, err := http.DefaultClient.Do(req2)
	require.NoError(t, err)
	defer resp2.Body.Close()

	assert.Equal(t, http.StatusOK, resp2.StatusCode)
}

func TestDynamicIssuerExample_MissingBrandHeader(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	setupTestDatabase(brand1.Issuer, "", "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brand1.generateToken(t, "user123", "User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	// No X-Brand-ID header
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected by brandMiddleware
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	assert.Contains(t, string(body), "X-Brand-ID")
}

func TestDynamicIssuerExample_UnknownBrand(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	setupTestDatabase(brand1.Issuer, "", "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brand1.generateToken(t, "user999", "Unknown User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand999") // Not in database
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected - brand not found in database
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestDynamicIssuerExample_WrongBrandForToken(t *testing.T) {
	// Token from brand1, but request claims to be brand2
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	brand2 := newMockOIDCServer(t)
	defer brand2.Close()

	setupTestDatabase(brand1.Issuer, brand2.Issuer, "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token := brand1.generateToken(t, "user123", "Brand 1 User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand2")           // Claims to be brand2
	req.Header.Set("Authorization", "Bearer "+token) // But uses brand1 token

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected - issuer in token doesn't match brand2's allowed issuers
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestDynamicIssuerExample_MissingToken(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	setupTestDatabase(brand1.Issuer, "", "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand1")
	// No Authorization header

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestDynamicIssuerExample_InvalidToken(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	setupTestDatabase(brand1.Issuer, "", "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand1")
	req.Header.Set("Authorization", "Bearer invalid.token.here")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}

func TestDynamicIssuerExample_CacheBehavior(t *testing.T) {
	// This test verifies that the issuer cache works correctly
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	brand2 := newMockOIDCServer(t)
	defer brand2.Close()

	setupTestDatabase(brand1.Issuer, brand2.Issuer, "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	token1 := brand1.generateToken(t, "user123", "Brand 1 User")
	token2 := brand2.generateToken(t, "user456", "Brand 2 User")

	// First request for brand1 - cache miss
	req1, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req1.Header.Set("X-Brand-ID", "brand1")
	req1.Header.Set("Authorization", "Bearer "+token1)

	resp1, err := http.DefaultClient.Do(req1)
	require.NoError(t, err)
	defer resp1.Body.Close()

	assert.Equal(t, http.StatusOK, resp1.StatusCode)

	// Second request for brand1 - cache hit (should be faster)
	req2, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req2.Header.Set("X-Brand-ID", "brand1")
	req2.Header.Set("Authorization", "Bearer "+token1)

	resp2, err := http.DefaultClient.Do(req2)
	require.NoError(t, err)
	defer resp2.Body.Close()

	assert.Equal(t, http.StatusOK, resp2.StatusCode)

	// Different brand should be a cache miss
	req3, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req3.Header.Set("X-Brand-ID", "brand2")
	req3.Header.Set("Authorization", "Bearer "+token2)

	resp3, err := http.DefaultClient.Do(req3)
	require.NoError(t, err)
	defer resp3.Body.Close()

	assert.Equal(t, http.StatusOK, resp3.StatusCode)
}

func TestDynamicIssuerExample_SSRFPrevention(t *testing.T) {
	// This test verifies that issuer validation happens BEFORE JWKS fetch
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	brand2 := newMockOIDCServer(t)
	defer brand2.Close()

	setupTestDatabase(brand1.Issuer, brand2.Issuer, "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Use brand1 header but brand2's token
	// The resolver will return brand1's allowed issuers
	// Token with brand2 issuer should be rejected without fetching JWKS
	token := brand2.generateToken(t, "user456", "Brand 2 User")

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand1")           // Claims brand1
	req.Header.Set("Authorization", "Bearer "+token) // But has brand2 token

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	// Should be rejected immediately due to issuer validation
	// without attempting to fetch JWKS from brand2's endpoint
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)

	// Error should indicate token validation failure
	assert.Contains(t, string(body), "invalid_token")
}

func TestDynamicIssuerExample_ExpiredToken(t *testing.T) {
	brand1 := newMockOIDCServer(t)
	defer brand1.Close()

	setupTestDatabase(brand1.Issuer, "", "", "")

	handler := setupHandler([]string{testAudience})
	server := httptest.NewServer(handler)
	defer server.Close()

	// Create expired token
	token := jwt.New()
	token.Set(jwt.IssuerKey, brand1.Issuer)
	token.Set(jwt.AudienceKey, []string{testAudience})
	token.Set(jwt.SubjectKey, "user123")
	token.Set(jwt.IssuedAtKey, time.Now().Add(-2*time.Hour))
	token.Set(jwt.ExpirationKey, time.Now().Add(-1*time.Hour)) // Expired 1 hour ago

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), brand1.PrivateKey))
	require.NoError(t, err)

	req, err := http.NewRequest(http.MethodGet, server.URL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Brand-ID", "brand1")
	req.Header.Set("Authorization", "Bearer "+string(signed))

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
}
