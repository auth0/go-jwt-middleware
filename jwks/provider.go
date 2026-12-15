package jwks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
	"gopkg.in/go-jose/go-jose.v2"
	josejson "gopkg.in/go-jose/go-jose.v2/json"

	"github.com/auth0/go-jwt-middleware/v2/internal/oidc"
)

// Provider handles getting JWKS from the specified IssuerURL and exposes
// KeyFunc which adheres to the keyFunc signature that the Validator requires.
// Most likely you will want to use the CachingProvider as it handles
// getting and caching JWKS which can help reduce request time and potential
// rate limiting from your provider.
type Provider struct {
	IssuerURL     *url.URL // Required.
	CustomJWKSURI *url.URL // Optional.
	Client        *http.Client
}

// ProviderOption is how options for the Provider are set up.
type ProviderOption func(*Provider)

// NewProvider builds and returns a new *Provider.
func NewProvider(issuerURL *url.URL, opts ...ProviderOption) *Provider {
	p := &Provider{
		IssuerURL: issuerURL,
		Client:    &http.Client{},
	}

	for _, opt := range opts {
		opt(p)
	}

	return p
}

// WithCustomJWKSURI will set a custom JWKS URI on the *Provider and
// call this directly inside the keyFunc in order to fetch the JWKS,
// skipping the oidc.GetWellKnownEndpointsFromIssuerURL call.
func WithCustomJWKSURI(jwksURI *url.URL) ProviderOption {
	return func(p *Provider) {
		p.CustomJWKSURI = jwksURI
	}
}

// WithCustomClient will set a custom *http.Client on the *Provider
func WithCustomClient(c *http.Client) ProviderOption {
	return func(p *Provider) {
		p.Client = c
	}
}

// KeyFunc adheres to the keyFunc signature that the Validator requires.
// While it returns an interface to adhere to keyFunc, as long as the
// error is nil the type will be *jose.JSONWebKeySet.
func (p *Provider) KeyFunc(ctx context.Context) (interface{}, error) {
	jwksURI := p.CustomJWKSURI
	if jwksURI == nil {
		wkEndpoints, err := oidc.GetWellKnownEndpointsFromIssuerURL(ctx, p.Client, *p.IssuerURL)
		if err != nil {
			return nil, err
		}

		jwksURI, err = url.Parse(wkEndpoints.JWKSURI)
		if err != nil {
			return nil, fmt.Errorf("could not parse JWKS URI from well known endpoints: %w", err)
		}
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("could not build request to get JWKS: %w", err)
	}

	response, err := p.Client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()

	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, fmt.Errorf("could not decode jwks: %w", err)
	}

	jwks, err := decodeJWKS(body)
	if err != nil {
		return nil, fmt.Errorf("could not decode jwks: %w", err)
	}

	return jwks, nil
}

// supportedKeyTypes are the "kty" values go-jose can decode, see the switch in
// jose.JSONWebKey.UnmarshalJSON.
var supportedKeyTypes = map[string]bool{"RSA": true, "EC": true, "OKP": true, "oct": true}

// decodeJWKS decodes a JWKS the way jose.JSONWebKeySet does. go-jose fails to decode the whole
// set on the first key with a "kty" it does not know, so one key of another type, for example a
// key of a newer type, would make every key of the set unusable. RFC 7517, section 5 says that
// keys of a type the implementation does not understand should be ignored.
//
// The JWKS is decoded as before first. Only when that fails, the keys with a "kty" that go-jose
// does not know are left out and the rest is decoded again. The original error is returned when
// no key had to be left out, when the rest still fails to decode (a malformed key of a known
// type), and when no key is left. Keys without a "kty", with a null or an empty one, entries that
// are not objects, and documents that go-jose's JSON decoder rejects (it is case-sensitive and
// does not accept duplicate members, unlike encoding/json) are kept, so they still make the
// decoding fail.
func decodeJWKS(body []byte) (*jose.JSONWebKeySet, error) {
	var jwks jose.JSONWebKeySet
	err := json.NewDecoder(bytes.NewReader(body)).Decode(&jwks)
	if err == nil {
		return &jwks, nil
	}

	filtered, skipped := withoutUnknownKeyTypes(body)
	if !skipped {
		return nil, err
	}

	var rest jose.JSONWebKeySet
	if json.Unmarshal(filtered, &rest) != nil || len(rest.Keys) == 0 {
		return nil, err
	}

	return &rest, nil
}

// withoutUnknownKeyTypes returns the JWKS without the keys whose "kty" is a non-empty string
// that go-jose does not support, and whether it left any out. It reads the document with
// go-jose's JSON decoder, the one jose.JSONWebKey uses, so that it sees the same members.
func withoutUnknownKeyTypes(body []byte) ([]byte, bool) {
	var document struct {
		Keys []josejson.RawMessage `json:"keys"`
	}
	if josejson.Unmarshal(body, &document) != nil || document.Keys == nil {
		return nil, false
	}

	kept := make([][]byte, 0, len(document.Keys))
	skipped := false

	for _, entry := range document.Keys {
		var header struct {
			Kty *string `json:"kty"`
		}

		if josejson.Unmarshal(entry, &header) == nil && header.Kty != nil &&
			*header.Kty != "" && !supportedKeyTypes[*header.Kty] {
			skipped = true

			continue
		}

		kept = append(kept, entry)
	}

	if !skipped {
		return nil, false
	}

	// Every entry was read from a valid document, so joining them cannot produce invalid JSON.
	filtered := append([]byte(`{"keys":[`), bytes.Join(kept, []byte(","))...)

	return append(filtered, `]}`...), true
}

// CachingProvider handles getting JWKS from the specified IssuerURL
// and caching them for CacheTTL time. It exposes KeyFunc which adheres
// to the keyFunc signature that the Validator requires.
// When the CacheTTL value has been reached, a JWKS refresh will be triggered
// in the background and the existing cached JWKS will be returned until the
// JWKS cache is updated, or if the request errors then it will be evicted from
// the cache.
// The cache is keyed by the issuer's hostname. The synchronousRefresh
// field determines whether the refresh is done synchronously or asynchronously.
// This can be set using the WithSynchronousRefresh option.
type CachingProvider struct {
	*Provider
	CacheTTL           time.Duration
	mu                 sync.RWMutex
	cache              map[string]cachedJWKS
	sem                *semaphore.Weighted
	synchronousRefresh bool
}

type cachedJWKS struct {
	jwks      *jose.JSONWebKeySet
	expiresAt time.Time
}

type CachingProviderOption func(*CachingProvider)

// NewCachingProvider builds and returns a new CachingProvider.
// If cacheTTL is zero then a default value of 1 minute will be used.
func NewCachingProvider(issuerURL *url.URL, cacheTTL time.Duration, opts ...interface{}) *CachingProvider {
	if cacheTTL == 0 {
		cacheTTL = 1 * time.Minute
	}

	var providerOpts []ProviderOption
	var cachingOpts []CachingProviderOption

	for _, opt := range opts {
		switch o := opt.(type) {
		case ProviderOption:
			providerOpts = append(providerOpts, o)
		case CachingProviderOption:
			cachingOpts = append(cachingOpts, o)
		default:
			panic(fmt.Sprintf("invalid option type: %T", o))
		}
	}
	cp := &CachingProvider{
		Provider:           NewProvider(issuerURL, providerOpts...),
		CacheTTL:           cacheTTL,
		cache:              map[string]cachedJWKS{},
		sem:                semaphore.NewWeighted(1),
		synchronousRefresh: false,
	}

	for _, opt := range cachingOpts {
		opt(cp)
	}

	return cp
}

// KeyFunc adheres to the keyFunc signature that the Validator requires.
// While it returns an interface to adhere to keyFunc, as long as the
// error is nil the type will be *jose.JSONWebKeySet.
func (c *CachingProvider) KeyFunc(ctx context.Context) (interface{}, error) {
	c.mu.RLock()

	issuer := c.IssuerURL.Hostname()

	if cached, ok := c.cache[issuer]; ok {
		if time.Now().After(cached.expiresAt) && c.sem.TryAcquire(1) {
			if !c.synchronousRefresh {
				go func() {
					defer c.sem.Release(1)
					refreshCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					_, err := c.refreshKey(refreshCtx, issuer)

					if err != nil {
						c.mu.Lock()
						delete(c.cache, issuer)
						c.mu.Unlock()
					}
				}()
				c.mu.RUnlock()
				return cached.jwks, nil
			} else {
				c.mu.RUnlock()
				defer c.sem.Release(1)
				return c.refreshKey(ctx, issuer)
			}
		}
		c.mu.RUnlock()
		return cached.jwks, nil
	}

	c.mu.RUnlock()
	return c.refreshKey(ctx, issuer)
}

// WithSynchronousRefresh sets whether the CachingProvider blocks on refresh.
// If set to true, it will block and wait for the refresh to complete.
// If set to false (default), it will return the cached JWKS and trigger a background refresh.
func WithSynchronousRefresh(blocking bool) CachingProviderOption {
	return func(cp *CachingProvider) {
		cp.synchronousRefresh = blocking
	}
}

func (c *CachingProvider) refreshKey(ctx context.Context, issuer string) (interface{}, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	jwks, err := c.Provider.KeyFunc(ctx)
	if err != nil {
		return nil, err
	}

	c.cache[issuer] = cachedJWKS{
		jwks:      jwks.(*jose.JSONWebKeySet),
		expiresAt: time.Now().Add(c.CacheTTL),
	}

	return jwks, nil
}
