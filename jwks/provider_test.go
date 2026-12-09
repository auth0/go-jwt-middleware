package jwks

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/go-jose/go-jose.v2"

	"github.com/auth0/go-jwt-middleware/v2/internal/oidc"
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
		provider := NewProvider(testServerURL)
		actualJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		if !cmp.Equal(expectedJWKS, actualJWKS) {
			t.Fatalf("jwks did not match: %s", cmp.Diff(expectedJWKS, actualJWKS))
		}
	})

	t.Run("It skips the discovery if a custom JWKS_URI is provided", func(t *testing.T) {
		customJWKSURI, err := url.Parse(testServer.URL + "/custom/jwks.json")
		require.NoError(t, err)

		provider := NewProvider(testServerURL, WithCustomJWKSURI(customJWKSURI))
		actualJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		if !cmp.Equal(expectedCustomJWKS, actualJWKS) {
			t.Fatalf("jwks did not match: %s", cmp.Diff(expectedCustomJWKS, actualJWKS))
		}
	})

	t.Run("It uses the specified custom client", func(t *testing.T) {
		client := &http.Client{
			Timeout: time.Hour, // Unused value. We only need this to have a client different from the default.
		}
		provider := NewProvider(testServerURL, WithCustomClient(client))
		if !cmp.Equal(client, provider.Client) {
			t.Fatalf("expected custom client %#v to be configured. Got: %#v", client, provider.Client)
		}
	})

	t.Run("It tells the provider to cancel fetching the JWKS if request is cancelled", func(t *testing.T) {
		ctx := context.Background()
		ctx, cancel := context.WithTimeout(ctx, 0)
		defer cancel()

		provider := NewProvider(testServerURL)
		_, err := provider.KeyFunc(ctx)
		if !strings.Contains(err.Error(), "context deadline exceeded") {
			t.Fatalf("was expecting context deadline to exceed but error is: %v", err)
		}
	})

	t.Run("It eventually re-caches the JWKS if they have expired when using CachingProvider", func(t *testing.T) {
		requestCount = 0
		expiredCachedJWKS, err := generateJWKS()
		require.NoError(t, err)

		provider := NewCachingProvider(testServerURL, 5*time.Minute)
		provider.cache[testServerURL.Hostname()] = cachedJWKS{
			jwks:      expiredCachedJWKS,
			expiresAt: time.Now().Add(-10 * time.Minute),
		}

		returnedJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)

		if !cmp.Equal(expiredCachedJWKS, returnedJWKS) {
			t.Fatalf("jwks did not match: %s", cmp.Diff(expiredCachedJWKS, returnedJWKS))
		}

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			returnedJWKS, err := provider.KeyFunc(context.Background())
			require.NoError(t, err)

			assert.True(c, cmp.Equal(expectedJWKS, returnedJWKS))
			assert.Equal(c, int32(2), requestCount)
		}, 1*time.Second, 250*time.Millisecond, "JWKS did not update")

		cacheExpiresAt := provider.cache[testServerURL.Hostname()].expiresAt
		if !time.Now().Before(cacheExpiresAt) {
			t.Fatalf("wanted cache item expiration to be in the future but it was not: %s", cacheExpiresAt)
		}
	})

	t.Run(
		"It only calls the API once when multiple requests come in when using the CachingProvider",
		func(t *testing.T) {
			requestCount = 0

			provider := NewCachingProvider(testServerURL, 5*time.Minute)

			var wg sync.WaitGroup
			for i := 0; i < 50; i++ {
				wg.Add(1)
				go func() {
					_, _ = provider.KeyFunc(context.Background())
					wg.Done()
				}()
			}
			wg.Wait()

			if requestCount != 2 {
				t.Fatalf("only wanted 2 requests (well known and jwks) , but we got %d requests", requestCount)
			}
		},
	)

	t.Run("It sets the caching TTL to 1 if 0 is provided when using the CachingProvider", func(t *testing.T) {
		provider := NewCachingProvider(testServerURL, 0)
		if provider.CacheTTL != time.Minute {
			t.Fatalf("was expecting cache ttl to be 1 minute")
		}
	})

	t.Run(
		"It fails to parse the jwks uri after fetching it from the discovery endpoint if malformed",
		func(t *testing.T) {
			malformedURL, err := url.Parse(testServer.URL + "/malformed")
			require.NoError(t, err)

			provider := NewProvider(malformedURL)
			_, err = provider.KeyFunc(context.Background())
			if !strings.Contains(err.Error(), "could not parse JWKS URI from well known endpoints") {
				t.Fatalf("wanted an error, but got %s", err)
			}
		},
	)

	t.Run("It only calls the API once when multiple requests come in when using the CachingProvider with expired cache", func(t *testing.T) {
		initialJWKS, err := generateJWKS()
		require.NoError(t, err)
		requestCount = 0

		provider := NewCachingProvider(testServerURL, 5*time.Minute)
		provider.cache[testServerURL.Hostname()] = cachedJWKS{
			jwks:      initialJWKS,
			expiresAt: time.Now(),
		}

		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				_, _ = provider.KeyFunc(context.Background())
				wg.Done()
			}()
		}
		wg.Wait()

		require.EventuallyWithT(t, func(c *assert.CollectT) {
			returnedJWKS, err := provider.KeyFunc(context.Background())
			require.NoError(t, err)

			assert.True(c, cmp.Equal(expectedJWKS, returnedJWKS))
			assert.Equal(c, int32(2), requestCount)
		}, 1*time.Second, 250*time.Millisecond, "JWKS did not update")
	})

	t.Run("It only calls the API once when multiple requests come in when using the CachingProvider with no cache", func(t *testing.T) {
		provider := NewCachingProvider(testServerURL, 5*time.Minute)
		requestCount = 0

		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				_, _ = provider.KeyFunc(context.Background())
				wg.Done()
			}()
		}
		wg.Wait()

		if requestCount != 2 {
			t.Fatalf("only wanted 2 requests (well known and jwks) , but we got %d requests", requestCount)
		}
	})

	t.Run("Should delete cache entry if the refresh request fails", func(t *testing.T) {
		malformedURL, err := url.Parse(testServer.URL + "/malformed")
		require.NoError(t, err)

		expiredCachedJWKS, err := generateJWKS()
		require.NoError(t, err)

		provider := NewCachingProvider(malformedURL, 5*time.Minute)
		provider.cache[malformedURL.Hostname()] = cachedJWKS{
			jwks:      expiredCachedJWKS,
			expiresAt: time.Now().Add(-10 * time.Minute),
		}

		// Trigger the refresh of the JWKS, which should return the cached JWKS
		returnedJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.Equal(t, expiredCachedJWKS, returnedJWKS)

		// Eventually it should return a nil JWKS
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			returnedJWKS, err := provider.KeyFunc(context.Background())
			require.Error(t, err)

			assert.Nil(c, returnedJWKS)

			cachedJWKS := provider.cache[malformedURL.Hostname()].jwks

			assert.Nil(t, cachedJWKS)
		}, 1*time.Second, 250*time.Millisecond, "JWKS did not get uncached")
	})
	t.Run("It only calls the API once when multiple requests come in when using the CachingProvider with expired cache (WithSynchronousRefresh)", func(t *testing.T) {
		initialJWKS, err := generateJWKS()
		require.NoError(t, err)
		atomic.StoreInt32(&requestCount, 0)

		provider := NewCachingProvider(testServerURL, 5*time.Minute, WithSynchronousRefresh(true))
		provider.cache[testServerURL.Hostname()] = cachedJWKS{
			jwks:      initialJWKS,
			expiresAt: time.Now(),
		}

		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				_, _ = provider.KeyFunc(context.Background())
				wg.Done()
			}()
		}
		wg.Wait()
		time.Sleep(2 * time.Second)
		// No need for Eventually since we're not blocking on refresh.
		returnedJWKS, err := provider.KeyFunc(context.Background())
		require.NoError(t, err)
		assert.True(t, cmp.Equal(expectedJWKS, returnedJWKS))

		// Non-blocking behavior may allow extra API calls before the cache updates.
		assert.Equal(t, int32(2), atomic.LoadInt32(&requestCount), "only wanted 2 requests (well known and jwks), but we got %d requests", atomic.LoadInt32(&requestCount))
	})

	t.Run("It only calls the API once when multiple requests come in when using the CachingProvider with no cache (WithSynchronousRefresh)", func(t *testing.T) {
		provider := NewCachingProvider(testServerURL, 5*time.Minute, WithSynchronousRefresh(true))
		atomic.StoreInt32(&requestCount, 0)

		var wg sync.WaitGroup
		for i := 0; i < 50; i++ {
			wg.Add(1)
			go func() {
				_, _ = provider.KeyFunc(context.Background())
				wg.Done()
			}()
		}
		wg.Wait()

		assert.Equal(t, int32(2), atomic.LoadInt32(&requestCount), "only wanted 2 requests (well known and jwks), but we got %d requests")
	})
	t.Run("It correctly applies both ProviderOptions and CachingProviderOptions when using the CachingProvider without breaking", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")
		jwksURL, _ := url.Parse("https://example.com/jwks")
		customClient := &http.Client{Timeout: 10 * time.Second}

		provider := NewCachingProvider(
			issuerURL,
			30*time.Second,
			WithCustomJWKSURI(jwksURL),
			WithCustomClient(customClient),
			WithSynchronousRefresh(true),
		)

		assert.Equal(t, jwksURL, provider.CustomJWKSURI, "CustomJWKSURI should be set correctly")
		assert.Equal(t, customClient, provider.Client, "Custom HTTP client should be set correctly")
		assert.True(t, provider.synchronousRefresh, "Synchronous refresh should be enabled")
	})
	t.Run("It panics when an invalid option type is provided when using the CachingProvider", func(t *testing.T) {
		issuerURL, _ := url.Parse("https://example.com")

		assert.Panics(t, func() {
			NewCachingProvider(
				issuerURL,
				30*time.Second,
				"invalid_option",
			)
		}, "Expected panic when passing an invalid option type")
	})
}

func generateJWKS() (*jose.JSONWebKeySet, error) {
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1653),
	}

	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("failed to generate private key")
	}

	rawCertificate, err := x509.CreateCertificate(
		rand.Reader,
		certificate,
		certificate,
		&privateKey.PublicKey,
		privateKey,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create certificate")
	}

	jwks := jose.JSONWebKeySet{
		Keys: []jose.JSONWebKey{
			{
				Key:   privateKey,
				KeyID: "kid",
				Certificates: []*x509.Certificate{
					{
						Raw: rawCertificate,
					},
				},
				CertificateThumbprintSHA1:   []uint8{},
				CertificateThumbprintSHA256: []uint8{},
			},
		},
	}

	return &jwks, nil
}

func setupTestServer(
	t *testing.T,
	expectedJWKS *jose.JSONWebKeySet,
	expectedCustomJWKS *jose.JSONWebKeySet,
	requestCount *int32,
) (server *httptest.Server) {
	t.Helper()

	var handler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(requestCount, 1)

		switch r.URL.String() {
		case "/malformed/.well-known/openid-configuration":
			wk := oidc.WellKnownEndpoints{JWKSURI: ":"}
			err := json.NewEncoder(w).Encode(wk)
			require.NoError(t, err)
		case "/.well-known/openid-configuration":
			wk := oidc.WellKnownEndpoints{JWKSURI: server.URL + "/.well-known/jwks.json"}
			err := json.NewEncoder(w).Encode(wk)
			require.NoError(t, err)
		case "/.well-known/jwks.json":
			err := json.NewEncoder(w).Encode(expectedJWKS)
			require.NoError(t, err)
		case "/custom/jwks.json":
			err := json.NewEncoder(w).Encode(expectedCustomJWKS)
			require.NoError(t, err)
		default:
			t.Fatalf("was not expecting to handle the following url: %s", r.URL.String())
		}
	})

	return httptest.NewServer(handler)
}

func Test_JWKSProvider_KeysOfAnUnknownType(t *testing.T) {
	expectedJWKS, err := generateJWKS()
	require.NoError(t, err)

	rsaKey, err := json.Marshal(expectedJWKS.Keys[0])
	require.NoError(t, err)

	const (
		mlDSAKey      = `{"kty":"AKP","alg":"ML-DSA-65","kid":"unusable-1","use":"sig","pub":"AAAA"}`
		unknownKey    = `{"kty":"XYZ","kid":"unusable-2","use":"sig"}`
		malformedRSA  = `{"kty":"RSA","kid":"malformed","use":"sig"}`
		truncatedBody = `{"keys":[`
	)

	jwksServer := func(t *testing.T, body string) *url.URL {
		t.Helper()

		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, err := w.Write([]byte(body))
			require.NoError(t, err)
		}))
		t.Cleanup(server.Close)

		serverURL, err := url.Parse(server.URL)
		require.NoError(t, err)

		return serverURL
	}

	keyFuncs := map[string]func(*url.URL) func(context.Context) (interface{}, error){
		"Provider": func(u *url.URL) func(context.Context) (interface{}, error) {
			return NewProvider(u, WithCustomJWKSURI(u)).KeyFunc
		},
		"CachingProvider": func(u *url.URL) func(context.Context) (interface{}, error) {
			return NewCachingProvider(u, 5*time.Minute, WithCustomJWKSURI(u)).KeyFunc
		},
	}

	for name, keyFunc := range keyFuncs {
		t.Run(name, func(t *testing.T) {
			t.Run("It ignores keys of an unknown type listed before and after the usable key", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+mlDSAKey+`,`+string(rsaKey)+`,`+unknownKey+`]}`)

				actual, err := keyFunc(u)(context.Background())
				require.NoError(t, err)

				jwks, ok := actual.(*jose.JSONWebKeySet)
				require.True(t, ok)
				require.Len(t, jwks.Keys, 1)
				assert.Equal(t, "kid", jwks.Keys[0].KeyID)
			})

			t.Run("It still decodes a set that only holds usable keys", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+string(rsaKey)+`]}`)

				actual, err := keyFunc(u)(context.Background())
				require.NoError(t, err)

				assert.Len(t, actual.(*jose.JSONWebKeySet).Keys, 1)
			})

			t.Run("It returns the go-jose error when none of the keys can be used", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+mlDSAKey+`,`+unknownKey+`]}`)

				_, err := keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
				assert.ErrorContains(t, err, "unknown json web key type 'AKP'")
			})

			t.Run("It still fails for a key of a known type that cannot be decoded", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+unknownKey+`,`+malformedRSA+`,`+string(rsaKey)+`]}`)

				_, err := keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
			})

			t.Run("It still fails for a key of a known type that cannot be decoded when no key is skipped", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+malformedRSA+`,`+string(rsaKey)+`]}`)

				_, err := keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
			})

			t.Run("It fails when the response body cannot be read completely", func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Length", "1000")
					_, err := w.Write([]byte(`{"keys":[`))
					require.NoError(t, err)
				}))
				t.Cleanup(server.Close)

				u, err := url.Parse(server.URL)
				require.NoError(t, err)

				_, err = keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
				assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
			})

			t.Run("It still fails for a document that is cut off", func(t *testing.T) {
				u := jwksServer(t, truncatedBody)

				_, err := keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
			})

			for entryName, entry := range map[string]string{
				"has no kty":         `{"kid":"no-kty","use":"sig"}`,
				"has a null kty":     `{"kty":null,"kid":"null-kty"}`,
				"has an empty kty":   `{"kty":"","kid":"empty-kty"}`,
				"is null":            `null`,
				"is an empty object": `{}`,
			} {
				t.Run("It still fails when an entry "+entryName, func(t *testing.T) {
					u := jwksServer(t, `{"keys":[`+unknownKey+`,`+entry+`,`+string(rsaKey)+`]}`)

					_, err := keyFunc(u)(context.Background())

					require.Error(t, err)
					assert.ErrorContains(t, err, "could not decode jwks")
				})
			}

			t.Run("It still fails when the keys member is repeated", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[`+unknownKey+`,`+string(rsaKey)+`],"keys":[`+string(rsaKey)+`]}`)

				_, err := keyFunc(u)(context.Background())

				require.Error(t, err)
				assert.ErrorContains(t, err, "could not decode jwks")
			})

			t.Run("It still decodes an empty set", func(t *testing.T) {
				u := jwksServer(t, `{"keys":[]}`)

				actual, err := keyFunc(u)(context.Background())
				require.NoError(t, err)

				jwks, ok := actual.(*jose.JSONWebKeySet)
				require.True(t, ok)
				assert.NotNil(t, jwks.Keys)
				assert.Empty(t, jwks.Keys)
			})
		})
	}
}
