package jwks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/auth0/go-jwt-middleware/v3/core"
	"github.com/auth0/go-jwt-middleware/v3/internal/oidc"
	"github.com/auth0/go-jwt-middleware/v3/validator"
)

func Test_JWKSProvider(t *testing.T) {
	var requestCount int32

	expectedJWKS, err := generateJWKS()
	require.NoError(t, err)

	expectedCustomJWKS, err := generateJWKS()
	require.NoError(t, err)

	testServer := setupTestServer(t, expectedJWKS, expectedCustomJWKS, &requestCount)
	defer testServer.Close()

	testServerURL, err := url.Parse(testServer.URL)
	require.NoError(t, err)

	t.Run("It correctly fetches the JWKS after calling the discovery endpoint", func(t *testing.T) {
		provider, err := NewProvider(WithIssuerURL(testServerURL))
		require.NoError(t, err)

		actualJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Verify JWKS is valid (jwk.Set type)
		jwkSet, ok := actualJWKS.(jwk.Set)
		require.True(t, ok, "expected jwk.Set type")
		require.NotNil(t, jwkSet)
		require.Greater(t, jwkSet.Len(), 0, "JWKS should contain at least one key")

		// Verify key ID matches
		key, found := jwkSet.Key(0)
		require.True(t, found, "should have at least one key")
		keyID, hasKeyID := key.KeyID()
		require.True(t, hasKeyID, "key should have a key ID")
		require.Equal(t, "kid", keyID)
	})

	t.Run("It skips the discovery if a custom JWKS_URI is provided", func(t *testing.T) {
		customJWKSURI, err := url.Parse(testServer.URL + "/custom/jwks.json")
		require.NoError(t, err)

		provider, err := NewProvider(
			WithIssuerURL(testServerURL),
			WithCustomJWKSURI(customJWKSURI),
		)
		require.NoError(t, err)

		actualJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Verify JWKS is valid (jwk.Set type)
		jwkSet, ok := actualJWKS.(jwk.Set)
		require.True(t, ok, "expected jwk.Set type")
		require.NotNil(t, jwkSet)
		require.Greater(t, jwkSet.Len(), 0, "JWKS should contain at least one key")

		// Verify key ID matches
		key, found := jwkSet.Key(0)
		require.True(t, found, "should have at least one key")
		keyID, hasKeyID := key.KeyID()
		require.True(t, hasKeyID, "key should have a key ID")
		require.Equal(t, "kid", keyID)
	})

	t.Run("It uses the specified custom client", func(t *testing.T) {
		client := &http.Client{
			Timeout: time.Hour, // Unused value. We only need this to have a client different from the default.
		}
		provider, err := NewProvider(
			WithIssuerURL(testServerURL),
			WithCustomClient(client),
		)
		require.NoError(t, err)

		require.Equal(t, client, provider.Client, "expected custom client to be configured")
	})

	t.Run("It tells the provider to cancel fetching the JWKS if request is cancelled", func(t *testing.T) {
		ctx := context.Background()
		ctx, cancel := context.WithTimeout(ctx, 0)
		defer cancel()

		provider, err := NewProvider(WithIssuerURL(testServerURL))
		require.NoError(t, err)

		_, err = provider.KeyFunc(ctx)
		if !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Fatalf("was expecting context deadline to exceed but error is: %v", err)
		}
	})

	t.Run("Provider returns error when issuer URL is missing", func(t *testing.T) {
		_, err := NewProvider() // No options provided
		require.Error(t, err)
		assert.Contains(t, err.Error(), "issuer URL is required")
	})

	t.Run("It only calls the API once when multiple requests come in when using the CachingProvider",
		func(t *testing.T) {
			requestCount = 0

			provider, err := NewCachingProvider(
				WithIssuerURL(testServerURL),
				WithCacheTTL(5*time.Minute),
			)
			require.NoError(t, err)

			var wg sync.WaitGroup
			for range 50 {
				wg.Add(1)
				go func() {
					_, _ = provider.KeyFunc(context.Background())
					wg.Done()
				}()
			}
			wg.Wait()

			// Should be 2 requests: well-known discovery + JWKS fetch
			// jwx cache handles concurrency, so subsequent requests use cache
			if requestCount > 2 {
				t.Fatalf("wanted at most 2 requests (well known and jwks), but we got %d requests", requestCount)
			}
		},
	)

	t.Run("It sets the caching TTL to 15 minutes if 0 is provided when using the CachingProvider", func(t *testing.T) {
		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(0),
		)
		require.NoError(t, err)
		require.NotNil(t, provider)
		// Default is 15 minutes - we can't directly inspect internal TTL with abstraction
		// but we can verify provider was created successfully
	})

	t.Run("It fails to parse the jwks uri after fetching it from the discovery endpoint if malformed",
		func(t *testing.T) {
			malformedURL, err := url.Parse(testServer.URL + "/malformed")
			require.NoError(t, err)

			provider, err := NewProvider(WithIssuerURL(malformedURL))
			require.NoError(t, err)

			_, err = provider.KeyFunc(context.Background())
			if !strings.Contains(err.Error(), "invalid jwks_uri") && !strings.Contains(err.Error(), "could not parse JWKS URI from well known endpoints") {
				t.Fatalf("wanted an error, but got %s", err)
			}
		},
	)

	t.Run("CachingProvider successfully fetches JWKS", func(t *testing.T) {
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(5*time.Minute),
		)
		require.NoError(t, err)

		// Fetch JWKS
		jwks, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks)

		// Should have fetched from server (well-known + JWKS)
		assert.GreaterOrEqual(t, int(requestCount), 2, "Should have made requests to fetch JWKS")
	})

	t.Run("CachingProvider accepts both ProviderOption and CachingProviderOption", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")
		jwksURL, _ := url.Parse("https://example.com/jwks")
		customClient := &http.Client{Timeout: 10 * time.Second}

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),       // ProviderOption - works directly!
			WithCacheTTL(30*time.Second),   // CachingProviderOption
			WithCustomJWKSURI(jwksURL),     // ProviderOption - works directly!
			WithCustomClient(customClient), // ProviderOption - works directly!
		)

		require.NoError(t, err)
		assert.NotNil(t, provider)
		// Options were applied successfully if no error
	})

	t.Run("CachingProvider with only issuerURL (minimal config)", func(t *testing.T) {
		// Test minimal configuration - only issuer URL provided
		// This tests the default values path in NewCachingProvider
		issuerURL, _ := url.Parse("https://example.com")

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),
		)

		require.NoError(t, err)
		assert.NotNil(t, provider)
		// Should use default HTTP client and cache TTL
	})

	t.Run("CachingProvider with issuerURL and custom client only", func(t *testing.T) {
		// Test partial configuration - issuer URL and custom client, no JWKS URI
		// This tests the path where Client is set but CustomJWKSURI is not
		issuerURL, _ := url.Parse("https://example.com")
		customClient := &http.Client{Timeout: 20 * time.Second}

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),
			WithCustomClient(customClient),
		)

		require.NoError(t, err)
		assert.NotNil(t, provider)
		// CustomJWKSURI should not be set, but Client should be
	})

	t.Run("CachingProvider with issuerURL and custom JWKS URI only", func(t *testing.T) {
		// Test partial configuration - issuer URL and custom JWKS URI, no custom client
		// This tests the path where CustomJWKSURI is set but Client is not
		issuerURL, _ := url.Parse("https://example.com")
		jwksURL, _ := url.Parse("https://example.com/custom-jwks")

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),
			WithCustomJWKSURI(jwksURL),
		)

		require.NoError(t, err)
		assert.NotNil(t, provider)
		// CustomJWKSURI should be set, but Client should use default
	})

	t.Run("CachingProvider returns error for missing issuerURL", func(t *testing.T) {
		_, err := NewCachingProvider(WithCacheTTL(5 * time.Minute))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "issuer URL is required")
	})

	t.Run("CachingProvider returns error for invalid option type", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")

		_, err := NewCachingProvider(
			WithIssuerURL(issuerURL),
			"invalid_option", // Invalid option type - should be rejected
		)

		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid option type")
		assert.Contains(t, err.Error(), "string") // Should mention the actual type
	})

	t.Run("CachingProvider with custom cache implementation", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")
		jwksURL, _ := url.Parse("https://example.com/jwks")

		// Mock cache for testing
		mockCache := &mockCache{
			jwks: expectedJWKS,
		}

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),    // ProviderOption - works directly!
			WithCacheTTL(5*time.Minute), // CachingProviderOption
			WithCustomJWKSURI(jwksURL),  // ProviderOption - works directly!
			WithCache(mockCache),        // CachingProviderOption
		)

		require.NoError(t, err)

		jwks, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Verify the mock cache was used and returned the expected JWKS
		assert.True(t, mockCache.getCalled, "Custom cache should be used")
		assert.Equal(t, expectedJWKS, jwks, "Should return JWKS from custom cache")
	})

	// Test option validation edge cases
	t.Run("Provider option validation", func(t *testing.T) {
		t.Run("WithIssuerURL rejects nil", func(t *testing.T) {
			_, err := NewProvider(WithIssuerURL(nil))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "issuer URL cannot be nil")
		})

		t.Run("WithCustomJWKSURI rejects nil", func(t *testing.T) {
			issuerURL, _ := url.Parse("https://example.com")
			_, err := NewProvider(
				WithIssuerURL(issuerURL),
				WithCustomJWKSURI(nil),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "custom JWKS URI cannot be nil")
		})

		t.Run("WithCustomClient rejects nil", func(t *testing.T) {
			issuerURL, _ := url.Parse("https://example.com")
			_, err := NewProvider(
				WithIssuerURL(issuerURL),
				WithCustomClient(nil),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "HTTP client cannot be nil")
		})
	})

	t.Run("CachingProvider option validation", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")

		t.Run("WithCacheTTL rejects negative duration", func(t *testing.T) {
			_, err := NewCachingProvider(
				WithIssuerURL(issuerURL),
				WithCacheTTL(-1*time.Second),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "cache TTL cannot be negative")
			assert.Contains(t, err.Error(), "invalid option")
		})

		t.Run("WithCache rejects nil", func(t *testing.T) {
			_, err := NewCachingProvider(
				WithIssuerURL(issuerURL),
				WithCache(nil),
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "cache cannot be nil")
			assert.Contains(t, err.Error(), "invalid option")
		})

		t.Run("ProviderOption error propagates through CachingProvider", func(t *testing.T) {
			// Test that ProviderOption errors are properly wrapped
			_, err := NewCachingProvider(
				WithIssuerURL(issuerURL),
				WithCustomClient(nil), // This should error
			)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "HTTP client cannot be nil")
			assert.Contains(t, err.Error(), "invalid option")
		})
	})

	t.Run("CachingProvider handles cache expiry correctly", func(t *testing.T) {
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(100*time.Millisecond), // Very short TTL for testing
		)
		require.NoError(t, err)

		// First fetch
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		firstRequestCount := atomic.LoadInt32(&requestCount)

		// Wait for cache to expire
		time.Sleep(150 * time.Millisecond)

		// Second fetch - should hit server again due to expired cache
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		secondRequestCount := atomic.LoadInt32(&requestCount)

		// Should have made more requests due to cache expiry
		assert.Greater(t, int(secondRequestCount), int(firstRequestCount),
			"Should have fetched again after cache expired")
	})

	t.Run("Provider handles network errors gracefully", func(t *testing.T) {
		// Invalid URL that will cause network error
		badURL, _ := url.Parse("http://invalid-host-that-does-not-exist-12345.com")

		provider, err := NewProvider(WithIssuerURL(badURL))
		require.NoError(t, err)

		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		// Should get an error related to fetching well-known endpoints
		assert.Contains(t, err.Error(), "could not fetch well-known endpoints")
	})

	t.Run("Provider handles JWKS fetch errors", func(t *testing.T) {
		// Setup a server that returns 404 for JWKS
		var badServer *httptest.Server
		badServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/openid-configuration" {
				wk := oidc.WellKnownEndpoints{
					Issuer:  badServer.URL,
					JWKSURI: badServer.URL + "/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			} else {
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer badServer.Close()

		badServerURL, _ := url.Parse(badServer.URL)
		provider, err := NewProvider(WithIssuerURL(badServerURL))
		require.NoError(t, err)

		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not fetch JWKS")
	})

	t.Run("CachingProvider handles JWKS URI discovery errors", func(t *testing.T) {
		// Invalid URL that will cause discovery error
		badURL, _ := url.Parse("http://invalid-host-that-does-not-exist-67890.com")

		provider, err := NewCachingProvider(
			WithIssuerURL(badURL),
			WithCacheTTL(5*time.Minute),
		)
		require.NoError(t, err)

		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		// Should propagate discovery error
		assert.Contains(t, err.Error(), "failed to discover JWKS URI")
	})

	t.Run("CachingProvider handles cache fetch errors", func(t *testing.T) {
		// Mock cache that returns errors
		errorCache := &mockErrorCache{
			err: fmt.Errorf("cache error"),
		}

		issuerURL, _ := url.Parse("https://example.com")
		jwksURL, _ := url.Parse("https://example.com/jwks")

		provider, err := NewCachingProvider(
			WithIssuerURL(issuerURL),
			WithCustomJWKSURI(jwksURL),
			WithCache(errorCache),
		)
		require.NoError(t, err)

		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cache error")
	})

	t.Run("jwxCache handles concurrent cache updates correctly", func(t *testing.T) {
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(50*time.Millisecond), // Very short TTL
		)
		require.NoError(t, err)

		// First request - populates cache
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Wait for cache to almost expire
		time.Sleep(60 * time.Millisecond)

		// Launch multiple concurrent requests to test double-check logic
		var wg sync.WaitGroup
		errors := make(chan error, 10)
		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := provider.KeyFunc(context.Background())
				if err != nil {
					errors <- err
				}
			}()
		}
		wg.Wait()
		close(errors)

		// All requests should succeed (verifies double-check logic prevents race conditions)
		for err := range errors {
			t.Errorf("Unexpected error from concurrent request: %v", err)
		}
	})

	t.Run("jwxCache double-check logic returns cached value", func(t *testing.T) {
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(1*time.Second), // Longer TTL for this test
		)
		require.NoError(t, err)

		// Populate cache
		jwks1, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		initialCount := atomic.LoadInt32(&requestCount)

		// Multiple immediate requests should use cache (double-check returns cached value)
		for range 5 {
			jwks2, err := provider.KeyFunc(context.Background())
			require.NoError(t, err)
			require.NotNil(t, jwks2)
		}

		// Request count should not significantly increase (cache is being used)
		finalCount := atomic.LoadInt32(&requestCount)
		assert.Equal(t, initialCount, finalCount, "Cached values should be used, not refetched")
		require.NotNil(t, jwks1)
	})

	t.Run("jwxCache handles jwk.Fetch errors", func(t *testing.T) {
		// Setup a server that returns 500 for JWKS
		var errorServer *httptest.Server
		errorServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.well-known/openid-configuration" {
				wk := oidc.WellKnownEndpoints{
					Issuer:  errorServer.URL,
					JWKSURI: errorServer.URL + "/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			} else {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("Internal Server Error"))
			}
		}))
		defer errorServer.Close()

		errorServerURL, _ := url.Parse(errorServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(errorServerURL),
			WithCacheTTL(5*time.Minute),
		)
		require.NoError(t, err)

		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "could not fetch JWKS")
	})

	// Proactive refresh tests
	t.Run("CachingProvider triggers background refresh at 80% TTL", func(t *testing.T) {
		requestCount = 0

		// Use a short TTL so we can test refresh behavior
		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(500*time.Millisecond), // 500ms TTL
		)
		require.NoError(t, err)

		// First fetch - populates cache
		jwks1, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks1)
		initialCount := atomic.LoadInt32(&requestCount)

		// Wait for 400ms (80% of 500ms TTL) - should trigger background refresh
		time.Sleep(420 * time.Millisecond)

		// Second fetch - should return cached immediately and trigger background refresh
		jwks2, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks2)

		// Give background refresh time to complete
		time.Sleep(200 * time.Millisecond)

		// Request count should have increased due to background refresh
		finalCount := atomic.LoadInt32(&requestCount)
		assert.Greater(t, int(finalCount), int(initialCount),
			"Background refresh should have fetched JWKS")
	})

	t.Run("CachingProvider prevents multiple concurrent background refreshes", func(t *testing.T) {
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(500*time.Millisecond),
		)
		require.NoError(t, err)

		// Populate cache
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		initialCount := atomic.LoadInt32(&requestCount)

		// Wait to enter refresh window
		time.Sleep(420 * time.Millisecond)

		// Multiple concurrent requests in refresh window
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = provider.KeyFunc(context.Background())
			}()
		}
		wg.Wait()

		// Give background refresh time to complete
		time.Sleep(200 * time.Millisecond)

		// Even with 20 concurrent requests, only ONE background refresh should have happened
		finalCount := atomic.LoadInt32(&requestCount)
		// We should see only 1 additional JWKS fetch (the background refresh)
		// Initial: well-known + JWKS = 2 requests
		// Background refresh: 1 JWKS fetch
		assert.LessOrEqual(t, int(finalCount), int(initialCount)+1,
			"Should only trigger one background refresh despite concurrent requests")
	})

	t.Run("CachingProvider serves cached data immediately during background refresh", func(t *testing.T) {
		// This test verifies that when a background refresh is triggered,
		// subsequent requests continue to be served from cache without blocking.
		// Instead of timing-based assertions (which are flaky across platforms),
		// we use a channel to coordinate and verify behavior.

		var slowServer *httptest.Server
		var slowRequestCount int32
		refreshStarted := make(chan struct{})
		refreshCompleted := make(chan struct{})

		slowServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			count := atomic.AddInt32(&slowRequestCount, 1)

			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  slowServer.URL,
					JWKSURI: slowServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				// Third request is the background refresh - make it slow
				if count == 3 {
					close(refreshStarted)
					time.Sleep(300 * time.Millisecond)
					defer close(refreshCompleted)
				}

				expectedJWKS, _ := generateJWKS()
				jsonData, _ := json.Marshal(expectedJWKS)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jsonData)
			}
		}))
		defer slowServer.Close()

		slowServerURL, _ := url.Parse(slowServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(slowServerURL),
			WithCacheTTL(500*time.Millisecond),
		)
		require.NoError(t, err)

		// Populate cache (requests 1 and 2)
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Wait to enter refresh window (80% of 500ms = 400ms)
		time.Sleep(420 * time.Millisecond)

		// Make request that triggers background refresh
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Wait for background refresh to start
		select {
		case <-refreshStarted:
			// Good - refresh started
		case <-time.After(100 * time.Millisecond):
			t.Fatal("Background refresh did not start")
		}

		// While refresh is in progress, make multiple requests
		// These should all succeed immediately from cache
		var wg sync.WaitGroup
		successCount := atomic.Int32{}

		for range 10 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := provider.KeyFunc(context.Background()); err == nil {
					successCount.Add(1)
				}
			}()
		}

		wg.Wait()

		// All requests should have succeeded from cache
		assert.Equal(t, int32(10), successCount.Load(),
			"All requests should succeed from cache while refresh is in progress")

		// Wait for refresh to complete
		<-refreshCompleted

		// Verify we had 3-4 requests: discovery, initial JWKS, background refresh
		// (and possibly one more if timing causes cache expiry during concurrent requests)
		requestCount := atomic.LoadInt32(&slowRequestCount)
		assert.True(t, requestCount >= 3 && requestCount <= 4,
			"Expected 3-4 requests (discovery, initial, background refresh), got %d", requestCount)
	})

	t.Run("CachingProvider continues serving cached data when background refresh fails", func(t *testing.T) {
		var failingServer *httptest.Server
		var shouldFail atomic.Bool
		shouldFail.Store(false) // Initially succeed

		failingServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  failingServer.URL,
					JWKSURI: failingServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				if shouldFail.Load() {
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				expectedJWKS, _ := generateJWKS()
				jsonData, _ := json.Marshal(expectedJWKS)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jsonData)
			}
		}))
		defer failingServer.Close()

		failingServerURL, _ := url.Parse(failingServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(failingServerURL),
			WithCacheTTL(5*time.Second), // Long TTL to avoid race with expiry
		)
		require.NoError(t, err)

		// Populate cache successfully
		jwks1, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks1)

		// Make future requests fail
		shouldFail.Store(true)

		// Wait to enter refresh window (80% of 5s = 4s)
		time.Sleep(4100 * time.Millisecond)

		// Request should still succeed with cached data, even though background refresh will fail
		// This request is still within cache TTL (5s), so it won't error out
		jwks2, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks2)

		// Give background refresh time to fail
		time.Sleep(200 * time.Millisecond)

		// Should still be able to serve from cache (still within 5s TTL)
		jwks3, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		require.NotNil(t, jwks3)
	})

	t.Run("CachingProvider refreshes cache successfully in background", func(t *testing.T) {
		var versionedServer *httptest.Server
		var currentKID atomic.Value
		currentKID.Store("v1-key")

		versionedServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  versionedServer.URL,
					JWKSURI: versionedServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				// Generate different JWKS based on kid (simulate key rotation)
				jwks, _ := generateJWKS()
				kid := currentKID.Load().(string)
				key, _ := jwks.Key(0)
				_ = key.Set(jwk.KeyIDKey, kid)

				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(jsonData)
			}
		}))
		defer versionedServer.Close()

		versionedServerURL, _ := url.Parse(versionedServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(versionedServerURL),
			WithCacheTTL(500*time.Millisecond),
		)
		require.NoError(t, err)

		// Get v1
		jwks1, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		set1 := jwks1.(jwk.Set)
		key1, _ := set1.Key(0)
		kid1, _ := key1.KeyID()
		assert.Equal(t, "v1-key", kid1)

		// Change kid on server (simulate key rotation)
		currentKID.Store("v2-key")

		// Wait to enter refresh window
		time.Sleep(420 * time.Millisecond)

		// Trigger background refresh
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Wait for background refresh to complete
		time.Sleep(200 * time.Millisecond)

		// New requests should get v2 (refreshed in background)
		jwks2, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		set2 := jwks2.(jwk.Set)
		key2, _ := set2.Key(0)
		kid2, _ := key2.KeyID()
		assert.Equal(t, "v2-key", kid2, "Cache should have been refreshed to v2 in background")
	})

	t.Run("CachingProvider race test for proactive refresh", func(t *testing.T) {
		// This test is designed to be run with -race flag to detect race conditions
		requestCount = 0

		provider, err := NewCachingProvider(
			WithIssuerURL(testServerURL),
			WithCacheTTL(300*time.Millisecond),
		)
		require.NoError(t, err)

		// Populate cache
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)

		// Launch multiple goroutines that will hit the refresh window
		var wg sync.WaitGroup
		for range 50 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				time.Sleep(250 * time.Millisecond) // Enter refresh window
				for range 5 {
					_, _ = provider.KeyFunc(context.Background())
					time.Sleep(10 * time.Millisecond)
				}
			}()
		}

		wg.Wait()
		// If there are race conditions, -race flag will detect them
	})

	t.Run("CachingProvider respects Cache-Control max-age header when configured TTL is shorter", func(t *testing.T) {
		var requestCount int32
		var cacheControlServer *httptest.Server

		// Create server that returns Cache-Control header
		cacheControlServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requestCount, 1)
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  cacheControlServer.URL,
					JWKSURI: cacheControlServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				jwks, _ := generateJWKS()
				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				// Set Cache-Control with 10 second max-age (longer than configured 2s TTL)
				w.Header().Set("Cache-Control", "public, max-age=10")
				_, _ = w.Write(jsonData)
			}
		}))
		defer cacheControlServer.Close()

		serverURL, _ := url.Parse(cacheControlServer.URL)

		// Create provider with 2-second default TTL (shorter than Cache-Control)
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
			WithCacheTTL(2*time.Second),
		)
		require.NoError(t, err)

		// First request - should fetch from server
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount) // Discovery + JWKS

		// Immediate second request - should use cache
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount) // No new requests

		// Wait for configured TTL to expire (2 seconds) but less than Cache-Control (10s)
		time.Sleep(2100 * time.Millisecond)

		// Third request - should NOT fetch again because Cache-Control (10s) is used
		// since configured TTL (2s) < Cache-Control (10s)
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount) // No new fetch (uses Cache-Control=10s, not 2s TTL)
	})

	t.Run("CachingProvider falls back to configured TTL when no Cache-Control", func(t *testing.T) {
		var requestCount int32
		var noCacheControlServer *httptest.Server

		// Create server without Cache-Control header
		noCacheControlServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requestCount, 1)
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  noCacheControlServer.URL,
					JWKSURI: noCacheControlServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				jwks, _ := generateJWKS()
				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				// No Cache-Control header
				_, _ = w.Write(jsonData)
			}
		}))
		defer noCacheControlServer.Close()

		serverURL, _ := url.Parse(noCacheControlServer.URL)

		// Create provider with 1-second TTL
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
			WithCacheTTL(1*time.Second),
		)
		require.NoError(t, err)

		// First request
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount) // Discovery + JWKS

		// Wait for configured TTL to expire
		time.Sleep(1100 * time.Millisecond)

		// Second request - should fetch again using configured TTL
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(3), requestCount) // New JWKS fetch
	})
}

func TestCachingProvider_RetriesDiscoveryAfterTransientFailure(t *testing.T) {
	var discoveryAttempts int32
	var discoveryServer *httptest.Server

	discoveryServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			attempt := atomic.AddInt32(&discoveryAttempts, 1)
			if attempt == 1 {
				// First attempt: simulate transient failure (503)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("Service Unavailable"))
				return
			}
			// Subsequent attempts: succeed
			wk := oidc.WellKnownEndpoints{
				Issuer:  discoveryServer.URL,
				JWKSURI: discoveryServer.URL + "/.well-known/jwks.json",
			}
			_ = json.NewEncoder(w).Encode(wk)
		case "/.well-known/jwks.json":
			jwks, _ := generateJWKS()
			jsonData, _ := json.Marshal(jwks)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(jsonData)
		}
	}))
	defer discoveryServer.Close()

	serverURL, _ := url.Parse(discoveryServer.URL)
	provider, err := NewCachingProvider(
		WithIssuerURL(serverURL),
		WithCacheTTL(5*time.Minute),
	)
	require.NoError(t, err)

	// First call should fail because discovery returns 503
	_, err = provider.KeyFunc(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to discover JWKS URI")

	// Second call should succeed because discovery is retried (not cached as "done")
	jwksResult, err := provider.KeyFunc(context.Background())
	require.NoError(t, err)
	require.NotNil(t, jwksResult)

	// Verify discovery was attempted twice
	assert.Equal(t, int32(2), atomic.LoadInt32(&discoveryAttempts),
		"Discovery should have been attempted twice (first failed, second succeeded)")
}

// mockCache is a test cache implementation
type mockCache struct {
	jwks      KeySet
	getCalled bool
}

func (m *mockCache) Get(ctx context.Context, jwksURI string) (KeySet, error) {
	m.getCalled = true
	return m.jwks, nil
}

// mockErrorCache is a cache implementation that always returns errors
type mockErrorCache struct {
	err error
}

func (m *mockErrorCache) Get(ctx context.Context, jwksURI string) (KeySet, error) {
	return nil, m.err
}

func generateJWKS() (jwk.Set, error) {
	// Generate RSA key
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key: %w", err)
	}

	// Create jwk.Key from RSA key using Import
	key, err := jwk.Import(privateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWK: %w", err)
	}

	// Set key ID
	if err := key.Set(jwk.KeyIDKey, "kid"); err != nil {
		return nil, fmt.Errorf("failed to set key ID: %w", err)
	}

	// Create JWKS set
	set := jwk.NewSet()
	if err := set.AddKey(key); err != nil {
		return nil, fmt.Errorf("failed to add key to set: %w", err)
	}

	return set, nil
}

func setupTestServer(
	t *testing.T,
	expectedJWKS jwk.Set,
	expectedCustomJWKS jwk.Set,
	requestCount *int32,
) (server *httptest.Server) {
	t.Helper()

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requestCount, 1)

		switch r.URL.String() {
		case "/malformed/.well-known/openid-configuration":
			wk := oidc.WellKnownEndpoints{
				Issuer:  server.URL + "/malformed",
				JWKSURI: ":",
			}
			err := json.NewEncoder(w).Encode(wk)
			require.NoError(t, err)
		case "/.well-known/openid-configuration":
			wk := oidc.WellKnownEndpoints{
				Issuer:  server.URL,
				JWKSURI: server.URL + "/.well-known/jwks.json",
			}
			err := json.NewEncoder(w).Encode(wk)
			require.NoError(t, err)
		case "/.well-known/jwks.json":
			// Convert jwk.Set to JSON
			jsonData, err := json.Marshal(expectedJWKS)
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, err = w.Write(jsonData)
			require.NoError(t, err)
		case "/custom/jwks.json":
			// Convert jwk.Set to JSON
			jsonData, err := json.Marshal(expectedCustomJWKS)
			require.NoError(t, err)
			w.Header().Set("Content-Type", "application/json")
			_, err = w.Write(jsonData)
			require.NoError(t, err)
		default:
			t.Fatalf("was not expecting to handle the following url: %s", r.URL.String())
		}
	})

	return httptest.NewServer(handler)
}

// TestParseCacheControl tests the parseCacheControl function with various inputs
func TestParseCacheControl(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected time.Duration
	}{
		// Valid cases
		{
			name:     "Simple max-age",
			input:    "max-age=3600",
			expected: 3600 * time.Second,
		},
		{
			name:     "max-age with public directive",
			input:    "public, max-age=3600",
			expected: 3600 * time.Second,
		},
		{
			name:     "max-age with must-revalidate",
			input:    "max-age=3600, must-revalidate",
			expected: 3600 * time.Second,
		},
		{
			name:     "Multiple directives",
			input:    "public, max-age=7200, must-revalidate",
			expected: 7200 * time.Second,
		},
		{
			name:     "Whitespace around directives",
			input:    "  public  ,   max-age=1800  ,  must-revalidate  ",
			expected: 1800 * time.Second,
		},
		{
			name:     "Minimum valid TTL (1 second)",
			input:    "max-age=1",
			expected: 1 * time.Second,
		},
		{
			name:     "Maximum valid TTL (7 days)",
			input:    "max-age=604800",
			expected: 604800 * time.Second, // 7 days
		},

		// Invalid cases - should return 0
		{
			name:     "Empty string",
			input:    "",
			expected: 0,
		},
		{
			name:     "No max-age directive",
			input:    "public, must-revalidate",
			expected: 0,
		},
		{
			name:     "Zero max-age",
			input:    "max-age=0",
			expected: 0,
		},
		{
			name:     "Negative max-age",
			input:    "max-age=-100",
			expected: 0,
		},
		{
			name:     "Invalid number format",
			input:    "max-age=abc",
			expected: 0,
		},
		{
			name:     "Decimal not supported",
			input:    "max-age=3600.5",
			expected: 0,
		},
		{
			name:     "Too small (less than 1 second)",
			input:    "max-age=0",
			expected: 0,
		},
		{
			name:     "Too large (more than 7 days)",
			input:    "max-age=604801", // 7 days + 1 second
			expected: 0,
		},
		{
			name:     "Way too large (1 year)",
			input:    "max-age=31536000",
			expected: 0,
		},
		{
			name:     "Overflow attempt",
			input:    "max-age=9999999999999",
			expected: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseCacheControl(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// TestCacheControlSecurity tests the security behavior: uses SHORTER of Cache-Control vs configured TTL
func TestCacheControlSecurity(t *testing.T) {
	t.Run("Security: prevents malicious server from extending cache", func(t *testing.T) {
		var requestCount int32
		var maliciousServer *httptest.Server

		// Malicious server tries to cache for 1 year
		maliciousServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requestCount, 1)
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  maliciousServer.URL,
					JWKSURI: maliciousServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				jwks, _ := generateJWKS()
				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				// Malicious: try to cache for 1 year (31536000 seconds)
				w.Header().Set("Cache-Control", "max-age=31536000")
				_, _ = w.Write(jsonData)
			}
		}))
		defer maliciousServer.Close()

		serverURL, _ := url.Parse(maliciousServer.URL)

		// Configure short 1-second TTL
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
			WithCacheTTL(1*time.Second),
		)
		require.NoError(t, err)

		// First request
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount) // Discovery + JWKS

		// Wait just over configured TTL (1 second)
		time.Sleep(1100 * time.Millisecond)

		// Second request - should fetch again because:
		// - Cache-Control says 1 year (31536000s) but exceeds 7-day max, so rejected → 0
		// - Falls back to configured TTL of 1s
		// - 1s has expired, so fetch again
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(3), requestCount, "Should fetch again after 1s (configured TTL), not 1 year")
	})

	t.Run("Uses Cache-Control when it's longer than configured TTL", func(t *testing.T) {
		var requestCount int32
		var longCacheServer *httptest.Server

		// Server wants to cache for 1 hour
		longCacheServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requestCount, 1)
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  longCacheServer.URL,
					JWKSURI: longCacheServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				jwks, _ := generateJWKS()
				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				// Cache-Control says 1 hour (within 7-day max, so valid)
				w.Header().Set("Cache-Control", "max-age=3600")
				_, _ = w.Write(jsonData)
			}
		}))
		defer longCacheServer.Close()

		serverURL, _ := url.Parse(longCacheServer.URL)

		// Configure shorter 1-second TTL
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
			WithCacheTTL(1*time.Second),
		)
		require.NoError(t, err)

		// First request
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount)

		// Wait just over configured TTL (1 second)
		time.Sleep(1100 * time.Millisecond)

		// Should NOT fetch again because configured TTL (1s) < max-age (3600s), so uses 3600s
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount, "Should use 1 hour Cache-Control, not 1s configured TTL")
	})

	t.Run("Respects shorter Cache-Control max-age for key rotation", func(t *testing.T) {
		var requestCount int32
		var shortCacheServer *httptest.Server

		// Server requests fast refresh (e.g., during key rotation)
		shortCacheServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&requestCount, 1)
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  shortCacheServer.URL,
					JWKSURI: shortCacheServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				jwks, _ := generateJWKS()
				jsonData, _ := json.Marshal(jwks)
				w.Header().Set("Content-Type", "application/json")
				// Provider requests 1-second refresh
				w.Header().Set("Cache-Control", "max-age=1")
				_, _ = w.Write(jsonData)
			}
		}))
		defer shortCacheServer.Close()

		serverURL, _ := url.Parse(shortCacheServer.URL)

		// Configure long 10-minute TTL
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
			WithCacheTTL(10*time.Minute),
		)
		require.NoError(t, err)

		// First request
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(2), requestCount)

		// Wait just over Cache-Control TTL (1 second)
		time.Sleep(1100 * time.Millisecond)

		// Should fetch again because max-age (1s) < configured TTL (10m),
		// and we respect the shorter max-age to support key rotation signals from the IdP
		_, err = provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, int32(3), requestCount, "Should respect shorter Cache-Control max-age for key rotation")
	})
}

// TestCacheControlBackgroundRefresh tests that background refresh respects the new Cache-Control logic
func TestCacheControlBackgroundRefresh(t *testing.T) {
	var requestCount int32
	var bgRefreshServer *httptest.Server

	bgRefreshServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&requestCount, 1)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			wk := oidc.WellKnownEndpoints{
				Issuer:  bgRefreshServer.URL,
				JWKSURI: bgRefreshServer.URL + "/.well-known/jwks.json",
			}
			_ = json.NewEncoder(w).Encode(wk)
		case "/.well-known/jwks.json":
			jwks, _ := generateJWKS()
			jsonData, _ := json.Marshal(jwks)
			w.Header().Set("Content-Type", "application/json")
			// Cache-Control with 10 seconds (longer than configured 2s TTL)
			w.Header().Set("Cache-Control", "max-age=10")
			_, _ = w.Write(jsonData)
		}
	}))
	defer bgRefreshServer.Close()

	serverURL, _ := url.Parse(bgRefreshServer.URL)

	// Configure with short 2s TTL, Cache-Control (10s) will be used since it's longer
	provider, err := NewCachingProvider(
		WithIssuerURL(serverURL),
		WithCacheTTL(2*time.Second),
	)
	require.NoError(t, err)

	// First request
	_, err = provider.KeyFunc(context.Background())
	require.NoError(t, err)
	assert.Equal(t, int32(2), requestCount) // Discovery + JWKS

	// Background refresh triggers at 80% of TTL
	// Effective TTL: max-age (10s) because configured TTL (2s) < max-age (10s)
	// 80% of 10s = 8s
	time.Sleep(8100 * time.Millisecond)

	// Trigger a request to observe background refresh effect
	_, err = provider.KeyFunc(context.Background())
	require.NoError(t, err)

	// Should have triggered background refresh by now
	// Allow time for background goroutine
	time.Sleep(500 * time.Millisecond)

	// Verify background refresh happened (request count should be 3: discovery + initial JWKS + background refresh)
	assert.GreaterOrEqual(t, atomic.LoadInt32(&requestCount), int32(3), "Background refresh should respect Cache-Control when configured TTL is shorter")
}

// TestFetchWithCacheControlErrorCases tests error handling in fetchWithCacheControl
func TestFetchWithCacheControlErrorCases(t *testing.T) {
	t.Run("Returns error for non-200 status code", func(t *testing.T) {
		var errorServer *httptest.Server
		errorServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  errorServer.URL,
					JWKSURI: errorServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				// Return 500 error
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte("Internal Server Error"))
			}
		}))
		defer errorServer.Close()

		serverURL, _ := url.Parse(errorServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
		)
		require.NoError(t, err)

		// Should return error
		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "returned status 500")
	})

	t.Run("Returns error for invalid JSON in response body", func(t *testing.T) {
		var invalidJSONServer *httptest.Server
		invalidJSONServer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/openid-configuration":
				wk := oidc.WellKnownEndpoints{
					Issuer:  invalidJSONServer.URL,
					JWKSURI: invalidJSONServer.URL + "/.well-known/jwks.json",
				}
				_ = json.NewEncoder(w).Encode(wk)
			case "/.well-known/jwks.json":
				w.Header().Set("Content-Type", "application/json")
				// Return invalid JSON
				_, _ = w.Write([]byte("not valid json"))
			}
		}))
		defer invalidJSONServer.Close()

		serverURL, _ := url.Parse(invalidJSONServer.URL)
		provider, err := NewCachingProvider(
			WithIssuerURL(serverURL),
		)
		require.NoError(t, err)

		// Should return error
		_, err = provider.KeyFunc(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse JWKS")
	})
}

// newJWKSServer serves OIDC discovery for an issuer, and the given handler as its JWKS. The
// setupTestServer helper takes a jwk.Set, which cannot hold keys of a type jwx does not support.
func newJWKSServer(t *testing.T, jwksHandler http.HandlerFunc) *httptest.Server {
	t.Helper()

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(oidc.WellKnownEndpoints{
				Issuer:  server.URL,
				JWKSURI: server.URL + "/.well-known/jwks.json",
			})
		case "/.well-known/jwks.json":
			jwksHandler(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	return server
}

// serveJWKS returns a handler that serves the given JWKS document.
func serveJWKS(jwksJSON string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(jwksJSON))
	}
}

// keyFuncsFor returns the key function of every provider that loads a JWKS.
func keyFuncsFor(t *testing.T, issuerURL *url.URL) map[string]func(context.Context) (any, error) {
	t.Helper()

	provider, err := NewProvider(WithIssuerURL(issuerURL))
	require.NoError(t, err)
	cachingProvider, err := NewCachingProvider(WithIssuerURL(issuerURL))
	require.NoError(t, err)

	return map[string]func(context.Context) (any, error){
		"Provider":        provider.KeyFunc,
		"CachingProvider": cachingProvider.KeyFunc,
	}
}

func newTestValidator(t *testing.T, issuer string, keyFunc func(context.Context) (any, error)) *validator.Validator {
	t.Helper()

	v, err := validator.New(
		validator.WithKeyFunc(keyFunc),
		validator.WithAlgorithm(validator.RS256),
		validator.WithIssuer(issuer),
		validator.WithAudience("test-audience"),
	)
	require.NoError(t, err)

	return v
}

func signTestToken(t *testing.T, issuer string, signingKey jwk.Key, signOptions ...jwt.Option) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Issuer(issuer).
		Audience([]string{"test-audience"}).
		Subject("test-subject").
		Expiration(time.Now().Add(time.Hour)).
		Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signingKey, signOptions...))
	require.NoError(t, err)

	return string(signed)
}

func newTestSigningKey(t *testing.T, keyID string) jwk.Key {
	t.Helper()

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	signingKey, err := jwk.Import(privateKey)
	require.NoError(t, err)
	require.NoError(t, signingKey.Set(jwk.KeyIDKey, keyID))

	return signingKey
}

// TestProviders_IgnoreKeysThatCannotBeParsed verifies that a JWKS which also contains a key
// of a type the library does not understand does not prevent the other keys from being used.
func TestProviders_IgnoreKeysThatCannotBeParsed(t *testing.T) {
	signingKey := newTestSigningKey(t, "signing-key")
	publicKey, err := jwk.PublicKeyOf(signingKey)
	require.NoError(t, err)
	publicKeyJSON, err := json.Marshal(publicKey)
	require.NoError(t, err)

	// The key with the unknown type is listed first, before the key that is used to sign.
	jwksJSON := fmt.Sprintf(`{"keys":[{"kty":"XYZ","use":"sig","kid":"unknown-key"},%s]}`, publicKeyJSON)
	server := newJWKSServer(t, serveJWKS(jwksJSON))
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)

	signedToken := signTestToken(t, server.URL, signingKey)

	for name, keyFunc := range keyFuncsFor(t, issuerURL) {
		t.Run(name+" returns the keys it can parse", func(t *testing.T) {
			keys, err := keyFunc(context.Background())
			require.NoError(t, err)

			set, ok := keys.(jwk.Set)
			require.True(t, ok, "expected jwk.Set type")
			assert.Equal(t, 1, set.Len())
			_, found := set.LookupKeyID("signing-key")
			assert.True(t, found, "the signing key should be in the set")
			_, found = set.LookupKeyID("unknown-key")
			assert.False(t, found, "the key with the unknown type should not be in the set")
		})

		t.Run(name+" validates a token signed with a key that is next to a key it cannot parse", func(t *testing.T) {
			v := newTestValidator(t, server.URL, keyFunc)

			_, err := v.ValidateToken(context.Background(), signedToken)
			require.NoError(t, err)
		})
	}
}

// TestProviders_AllKeysCannotBeParsed verifies that, when none of the keys can be parsed, the
// JWKS fails to load with the error that was returned before keys were skipped.
func TestProviders_AllKeysCannotBeParsed(t *testing.T) {
	signingKey := newTestSigningKey(t, "signing-key")
	server := newJWKSServer(t, serveJWKS(`{"keys":[{"kty":"XYZ","use":"sig","kid":"signing-key"}]}`))
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)

	signedToken := signTestToken(t, server.URL, signingKey)

	for name, keyFunc := range keyFuncsFor(t, issuerURL) {
		t.Run(name+" returns the parse error", func(t *testing.T) {
			_, err := keyFunc(context.Background())
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid key type from JSON (XYZ)")
		})

		t.Run(name+" fails validation with a JWKS fetch error", func(t *testing.T) {
			v := newTestValidator(t, server.URL, keyFunc)

			_, err := v.ValidateToken(context.Background(), signedToken)
			require.Error(t, err)

			var validationErr *core.ValidationError
			require.ErrorAs(t, err, &validationErr)
			assert.Equal(t, core.ErrorCodeJWKSFetchFailed, validationErr.Code)
		})
	}
}

// TestProviders_StillFailOnKeysOfASupportedTypeThatAreMalformed verifies that only keys of a type
// the library does not understand are left out: a malformed key of a supported type, or an entry
// that is not a key, still makes the JWKS fail to load, as it did before.
func TestProviders_StillFailOnKeysOfASupportedTypeThatAreMalformed(t *testing.T) {
	signingKey := newTestSigningKey(t, "signing-key")
	publicKey, err := jwk.PublicKeyOf(signingKey)
	require.NoError(t, err)
	publicKeyJSON, err := json.Marshal(publicKey)
	require.NoError(t, err)

	tests := map[string]string{
		"an RSA key without an exponent": `{"kty":"RSA","kid":"signing-key","n":"AQAB"}`,
		"a key without a type":           `{"kid":"no-type"}`,
		"an entry that is not a key":     `"not a key"`,
		"a null entry":                   `null`,
	}

	for name, entry := range tests {
		// A key of an unknown type is present as well, so that the keys that can be left out are tried.
		jwksJSON := fmt.Sprintf(`{"keys":[{"kty":"XYZ","kid":"unknown-key"},%s,%s]}`, entry, publicKeyJSON)
		server := newJWKSServer(t, serveJWKS(jwksJSON))
		issuerURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		for providerName, keyFunc := range keyFuncsFor(t, issuerURL) {
			t.Run(providerName+" fails with "+name, func(t *testing.T) {
				_, err := keyFunc(context.Background())
				require.Error(t, err)
			})
		}
	}
}

// TestParseJWKS_NothingToLeaveOut verifies that a JWKS that does not parse, and from which there
// is no key of an unsupported type to leave out (or that cannot be filtered safely, or that fails
// for another reason once the keys are left out), returns the original parse error. That error's
// key index then points into the JWKS as it was received.
func TestParseJWKS_NothingToLeaveOut(t *testing.T) {
	tests := map[string]string{
		"a document that is not JSON":                      `not json`,
		"a document that is not an object":                 `[]`,
		"a document without a keys member":                 `{"kid":"a"}`,
		"a keys member that is not a list":                 `{"keys":"a"}`,
		"only keys of a supported type":                    `{"keys":[{"kty":"RSA","kid":"a"}]}`,
		"a key set with a malformed RSA key":               `{"keys":[{"kty":"RSA","kid":"a","n":"AQAB"}]}`,
		"a kty that is not a string":                       `{"keys":[{"kty":7,"kid":"a"}]}`,
		"only an empty kty":                                `{"keys":[{"kty":"","kid":"a"}]}`,
		"an empty kty next to an unknown":                  `{"keys":[{"kty":"","kid":"a"},{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]}`,
		"a null kty next to an unknown":                    `{"keys":[{"kty":null,"kid":"a"},{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]}`,
		"keys present twice":                               `{"keys":[{"kty":"RSA","n":"AQAB"}],"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]}`,
		"keys present twice, malformed last":               `{"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}],"keys":[{"kty":"RSA","n":"AQAB"}]}`,
		"a document cut off after keys":                    `{"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]`,
		"a document cut off after another member":          `{"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}],"x":1`,
		"a document cut off before keys":                   `{"x":1,"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]`,
		"a document cut off after keys and trailing space": "{\"keys\":[{\"kty\":\"XYZ\"},{\"kty\":\"oct\",\"k\":\"AQAB\"}] \n",
		"a stray bracket after keys":                       `{"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]]`,
		"a number that is out of range before keys":        `{"x":1e400,"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]}`,
		"a number that is out of range after keys":         `{"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}],"x":1e400}`,
		"a number that is out of range in a member":        `{"x":{"y":[-1e999]},"keys":[{"kty":"XYZ"},{"kty":"oct","k":"AQAB"}]}`,
		"a key that is malformed, after an unknown type":   `{"keys":[{"kty":"XYZ"},{"kty":"RSA","n":"AQAB"},{"kty":"oct","k":"AQAB"}]}`,
	}

	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			_, wantErr := jwk.Parse([]byte(body))
			require.Error(t, wantErr)

			_, err := parseJWKS([]byte(body), func(b []byte) (jwk.Set, error) { return jwk.Parse(b) })
			require.Error(t, err)
			assert.Equal(t, wantErr.Error(), err.Error())
		})
	}
}

// TestFetchJWKS_Errors verifies the errors returned when the JWKS cannot be fetched. They are the
// ones jwk.Fetch returns.
func TestFetchJWKS_Errors(t *testing.T) {
	t.Run("the request cannot be created", func(t *testing.T) {
		_, err := fetchJWKS(context.Background(), http.DefaultClient, "http://example.com/\x7f")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "jwk.Fetch: failed to create new request")
	})

	t.Run("the request fails", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		jwksURL := server.URL
		server.Close()

		_, err := fetchJWKS(context.Background(), http.DefaultClient, jwksURL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "jwk.Fetch: request failed")
	})

	t.Run("the body cannot be read", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(truncatedBody))
		t.Cleanup(server.Close)

		_, err := fetchJWKS(context.Background(), http.DefaultClient, server.URL)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "jwk.Fetch: failed to read response body")
	})
}

// TestCachingProvider_JWKSBodyCannotBeRead verifies that a body that cannot be read fails the load.
func TestCachingProvider_JWKSBodyCannotBeRead(t *testing.T) {
	server := newJWKSServer(t, truncatedBody)
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	provider, err := NewCachingProvider(WithIssuerURL(issuerURL))
	require.NoError(t, err)

	_, err = provider.KeyFunc(context.Background())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse JWKS")
}

// truncatedBody announces a longer body than it sends, so that reading the body fails.
func truncatedBody(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Length", "100")
	_, _ = w.Write([]byte(`{"keys"`))
}

// TestProviders_EmptyJWKS verifies that a JWKS without any keys still loads as an empty set.
func TestProviders_EmptyJWKS(t *testing.T) {
	server := newJWKSServer(t, serveJWKS(`{"keys":[]}`))
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)

	for name, keyFunc := range keyFuncsFor(t, issuerURL) {
		t.Run(name, func(t *testing.T) {
			keys, err := keyFunc(context.Background())
			require.NoError(t, err)

			set, ok := keys.(jwk.Set)
			require.True(t, ok, "expected jwk.Set type")
			assert.Equal(t, 0, set.Len())
		})
	}
}

// TestProvider_FetchErrorMessagesAreUnchanged verifies that the errors returned when the JWKS
// cannot be fetched are the ones returned by jwk.Fetch, which the provider used to call.
func TestProvider_FetchErrorMessagesAreUnchanged(t *testing.T) {
	server := newJWKSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)
	provider, err := NewProvider(WithIssuerURL(issuerURL))
	require.NoError(t, err)

	_, err = provider.KeyFunc(context.Background())
	require.Error(t, err)
	assert.Equal(t, "could not fetch JWKS: jwk.Fetch: request returned status 500, expected 200", err.Error())
}

// TestProviders_SingleRemainingKeyIsUsedForTokensWithoutKeyID documents that, when keys are left
// out and a single key remains, that key verifies tokens that have no "kid" (the validator passes
// jws.WithUseDefault(true)). The signature still has to verify.
func TestProviders_SingleRemainingKeyIsUsedForTokensWithoutKeyID(t *testing.T) {
	newKeyWithoutKeyID := func(t *testing.T) jwk.Key {
		t.Helper()
		privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		key, err := jwk.Import(privateKey)
		require.NoError(t, err)
		return key
	}

	signingKey := newKeyWithoutKeyID(t)
	publicKey, err := jwk.PublicKeyOf(signingKey)
	require.NoError(t, err)
	publicKeyJSON, err := json.Marshal(publicKey)
	require.NoError(t, err)

	server := newJWKSServer(t, serveJWKS(fmt.Sprintf(`{"keys":[{"kty":"XYZ","kid":"unknown-key"},%s]}`, publicKeyJSON)))
	issuerURL, err := url.Parse(server.URL)
	require.NoError(t, err)

	validToken := signTestToken(t, server.URL, signingKey)
	otherKeyToken := signTestToken(t, server.URL, newKeyWithoutKeyID(t))

	for name, keyFunc := range keyFuncsFor(t, issuerURL) {
		t.Run(name+" accepts a token without a kid that is signed with the remaining key", func(t *testing.T) {
			v := newTestValidator(t, server.URL, keyFunc)

			_, err := v.ValidateToken(context.Background(), validToken)
			require.NoError(t, err)
		})

		t.Run(name+" rejects a token without a kid that is signed with another key", func(t *testing.T) {
			v := newTestValidator(t, server.URL, keyFunc)

			_, err := v.ValidateToken(context.Background(), otherKeyToken)
			require.Error(t, err)
		})
	}
}

func TestCachingProvider_RefetchesJWKSOnUnknownKeyID(t *testing.T) {
	servedKeys := jwk.NewSet()
	var requestCount atomic.Int32
	var failFetch bool
	var beforeResponse func()
	server := newJWKSServer(t, func(w http.ResponseWriter, _ *http.Request) {
		requestCount.Add(1)
		if failFetch {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		body, _ := json.Marshal(servedKeys)
		if beforeResponse != nil {
			beforeResponse()
		}
		_, _ = w.Write(body)
	})
	issuer := server.URL
	issuerURL, err := url.Parse(issuer)
	require.NoError(t, err)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}

	oldKey := newTestSigningKey(t, "old-key")
	newKey := newTestSigningKey(t, "new-key")
	oldPublicKey, err := jwk.PublicKeyOf(oldKey)
	require.NoError(t, err)
	newPublicKey, err := jwk.PublicKeyOf(newKey)
	require.NoError(t, err)
	laterKey := newTestSigningKey(t, "later-key")
	laterPublicKey, err := jwk.PublicKeyOf(laterKey)
	require.NoError(t, err)
	oldKeyToken := signTestToken(t, issuer, oldKey)
	newKeyToken := signTestToken(t, issuer, newKey)
	laterKeyToken := signTestToken(t, issuer, laterKey)

	reset := func(t *testing.T, opts ...any) *validator.Validator {
		t.Helper()

		require.NoError(t, servedKeys.Clear())
		require.NoError(t, servedKeys.AddKey(oldPublicKey))
		failFetch = false
		beforeResponse = nil
		provider, err := NewCachingProvider(append([]any{WithIssuerURL(issuerURL), WithCustomClient(client)}, opts...)...)
		require.NoError(t, err)
		v := newTestValidator(t, issuer, provider.KeyFunc)

		_, err = v.ValidateToken(t.Context(), oldKeyToken)
		require.NoError(t, err)
		requestCount.Store(0)

		return v
	}

	t.Run("refetches when the kid is unknown", func(t *testing.T) {
		v := reset(t)
		require.NoError(t, servedKeys.AddKey(newPublicKey))

		_, err := v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		require.Equal(t, int32(1), requestCount.Load())
	})

	t.Run("rate limits refetches until the interval passes", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			v := reset(t)

			require.NoError(t, servedKeys.AddKey(newPublicKey))
			_, err := v.ValidateToken(t.Context(), newKeyToken)
			require.NoError(t, err)
			require.Equal(t, int32(1), requestCount.Load())

			require.NoError(t, servedKeys.AddKey(laterPublicKey))
			_, err = v.ValidateToken(t.Context(), laterKeyToken)
			require.ErrorContains(t, err, `failed to find key with key ID "later-key"`)
			require.Equal(t, int32(1), requestCount.Load(), "refetch must be rate limited")

			time.Sleep(5 * time.Minute)

			_, err = v.ValidateToken(t.Context(), laterKeyToken)
			require.NoError(t, err)
			require.Equal(t, int32(2), requestCount.Load())
		})
	})

	t.Run("falls back to the cached set when the refetch fails", func(t *testing.T) {
		v := reset(t)
		require.NoError(t, servedKeys.AddKey(newPublicKey))
		failFetch = true

		_, err := v.ValidateToken(t.Context(), newKeyToken)
		require.ErrorContains(t, err, `failed to find key with key ID "new-key"`)
		require.Equal(t, int32(1), requestCount.Load())

		failFetch = false
		_, err = v.ValidateToken(t.Context(), newKeyToken)
		require.ErrorContains(t, err, `failed to find key with key ID "new-key"`)
		require.Equal(t, int32(1), requestCount.Load(), "the failed refetch must count toward the rate limit")

		_, err = v.ValidateToken(t.Context(), oldKeyToken)
		require.NoError(t, err)
	})

	t.Run("finishes the refetch for a request that was already cancelled", func(t *testing.T) {
		v := reset(t)
		require.NoError(t, servedKeys.AddKey(newPublicKey))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := v.ValidateToken(ctx, newKeyToken)
		require.ErrorIs(t, err, context.Canceled)

		_, err = v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		require.Equal(t, int32(1), requestCount.Load())
	})

	t.Run("finishes the refetch for a request cancelled during it", func(t *testing.T) {
		v := reset(t)
		require.NoError(t, servedKeys.AddKey(newPublicKey))
		ctx, cancel := context.WithCancel(t.Context())
		beforeResponse = cancel

		_, err := v.ValidateToken(ctx, newKeyToken)
		require.ErrorIs(t, err, context.Canceled)

		_, err = v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		require.Equal(t, int32(1), requestCount.Load())
	})

	t.Run("gives the new key to requests arriving during the refetch", func(t *testing.T) {
		v := reset(t)
		require.NoError(t, servedKeys.AddKey(newPublicKey))
		duringRefetch := make(chan error, 5)
		beforeResponse = func() {
			for range 5 {
				go func() {
					_, err := v.ValidateToken(t.Context(), newKeyToken)
					duringRefetch <- err
				}()
			}
		}

		_, err := v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		for range 5 {
			require.NoError(t, <-duringRefetch)
		}
		require.Equal(t, int32(1), requestCount.Load())
	})

	t.Run("does not refetch when the interval is 0", func(t *testing.T) {
		v := reset(t, WithUnknownKeyIDRefetchInterval(0))
		require.NoError(t, servedKeys.AddKey(newPublicKey))

		_, err := v.ValidateToken(t.Context(), newKeyToken)
		require.ErrorContains(t, err, `failed to find key with key ID "new-key"`)
		require.Equal(t, int32(0), requestCount.Load())
	})

	t.Run("rejects a negative interval", func(t *testing.T) {
		_, err := NewCachingProvider(WithIssuerURL(issuerURL), WithUnknownKeyIDRefetchInterval(-time.Second))
		require.ErrorContains(t, err, "unknown key ID refetch interval cannot be negative")

		_, err = NewMultiIssuerProvider(WithMultiIssuerUnknownKeyIDRefetchInterval(-time.Second))
		require.ErrorContains(t, err, "unknown key ID refetch interval cannot be negative")
	})

	t.Run("does not refetch for a token without a kid or with an empty one", func(t *testing.T) {
		v := reset(t)
		signingKey := newTestSigningKey(t, "")
		emptyKeyIDHeaders := jws.NewHeaders()
		require.NoError(t, emptyKeyIDHeaders.Set(jws.KeyIDKey, ""))

		_, err := v.ValidateToken(t.Context(), signTestToken(t, issuer, signingKey))
		require.Error(t, err)
		_, err = v.ValidateToken(t.Context(), signTestToken(t, issuer, signingKey, jws.WithProtectedHeaders(emptyKeyIDHeaders)))
		require.Error(t, err)
		require.Equal(t, int32(0), requestCount.Load())
	})

	t.Run("does not refetch for a token from an unknown issuer", func(t *testing.T) {
		v := reset(t)

		_, err := v.ValidateToken(t.Context(), signTestToken(t, "https://unknown-issuer.example.com/", newKey))
		require.ErrorContains(t, err, "does not match any expected issuer")
		require.Equal(t, int32(0), requestCount.Load())
	})

	t.Run("does not let a background refresh that started before a key was added hide it", func(t *testing.T) {
		v := reset(t, WithCacheTTL(500*time.Millisecond))
		refetched := make(chan error, 1)
		beforeResponse = func() {
			if requestCount.Load() != 1 {
				return
			}
			_ = servedKeys.AddKey(newPublicKey)
			go func() {
				_, err := v.ValidateToken(t.Context(), newKeyToken)
				refetched <- err
			}()
			time.Sleep(100 * time.Millisecond) // The refetch finishes first unless it waits for the background refresh
		}

		time.Sleep(420 * time.Millisecond) // Past 80% of the TTL, so the next request starts a background refresh
		_, err := v.ValidateToken(t.Context(), oldKeyToken)
		require.NoError(t, err)
		require.NoError(t, <-refetched)
		time.Sleep(200 * time.Millisecond) // The background refresh has stored its response

		_, err = v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		require.Equal(t, int32(2), requestCount.Load())
	})

	t.Run("serves a rate limited request while a background refresh holds the fetch lock", func(t *testing.T) {
		v := reset(t, WithCacheTTL(500*time.Millisecond))
		require.NoError(t, servedKeys.AddKey(newPublicKey))
		_, err := v.ValidateToken(t.Context(), newKeyToken)
		require.NoError(t, err)
		rateLimited := make(chan error, 1)
		beforeResponse = func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Second) // Times out if it waits for the background refresh
			defer cancel()
			_, err := v.ValidateToken(ctx, laterKeyToken)
			rateLimited <- err
		}

		time.Sleep(420 * time.Millisecond) // Past 80% of the TTL, so the next request starts a background refresh
		_, err = v.ValidateToken(t.Context(), oldKeyToken)
		require.NoError(t, err)
		require.ErrorContains(t, <-rateLimited, `failed to find key with key ID "later-key"`)
	})
}
