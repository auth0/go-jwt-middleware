package jwks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"golang.org/x/sync/singleflight"

	"github.com/auth0/go-jwt-middleware/v3/internal/oidc"
	"github.com/auth0/go-jwt-middleware/v3/validator"
)

const detachedFetchTimeout = 30 * time.Second

// KeySet represents a set of JSON Web Keys.
// This interface abstracts the underlying JWKS implementation.
type KeySet any

// Cache defines the interface for JWKS caching implementations.
// This abstraction allows swapping the underlying cache provider.
type Cache interface {
	// Get retrieves a JWKS from the cache or fetches it if not cached.
	Get(ctx context.Context, jwksURI string) (KeySet, error)
}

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

// NewProvider builds and returns a new *Provider.
// Required options:
//   - WithIssuerURL: OIDC issuer URL for JWKS discovery
//
// Optional options:
//   - WithCustomJWKSURI: Custom JWKS URI (skips discovery)
//   - WithCustomClient: Custom HTTP client
//
// Example:
//
//	provider, err := jwks.NewProvider(
//	    jwks.WithIssuerURL(issuerURL),
//	    jwks.WithCustomClient(myHTTPClient),
//	)
func NewProvider(opts ...ProviderOption) (*Provider, error) {
	p := &Provider{
		Client: &http.Client{Timeout: 30 * time.Second},
	}

	// Apply all options
	for _, opt := range opts {
		if err := opt(p); err != nil {
			return nil, fmt.Errorf("invalid option: %w", err)
		}
	}

	// Validate required fields
	if p.IssuerURL == nil {
		return nil, fmt.Errorf("issuer URL is required (use WithIssuerURL)")
	}

	return p, nil
}

// KeyFunc adheres to the keyFunc signature that the Validator requires.
// While it returns an interface to adhere to keyFunc, as long as the
// error is nil the type will be jwk.Set.
func (p *Provider) KeyFunc(ctx context.Context) (any, error) {
	jwksURI := p.CustomJWKSURI
	if jwksURI == nil {
		// Fetch OIDC discovery metadata with MCD double-validation
		wkEndpoints, err := oidc.GetWellKnownEndpointsFromIssuerURL(
			ctx,
			p.Client,
			*p.IssuerURL,
			p.IssuerURL.String(),
		)
		if err != nil {
			return nil, err
		}

		jwksURI, err = url.Parse(wkEndpoints.JWKSURI)
		if err != nil {
			return nil, fmt.Errorf("could not parse JWKS URI from well known endpoints: %w", err)
		}
	}

	// Fetch JWKS
	set, err := fetchJWKS(ctx, p.Client, jwksURI.String())
	if err != nil {
		return nil, fmt.Errorf("could not fetch JWKS: %w", err)
	}

	return set, nil
}

// fetchJWKS fetches and parses the JWKS at the given URI. It does what jwk.Fetch does, except
// that keys that cannot be parsed, such as keys of a type that jwx does not support, are skipped
// so that they do not prevent the other keys in the set from being used. jwk.Fetch cannot be
// configured to do this. The error messages are the ones jwk.Fetch returns, so that code matching
// on them keeps working.
func fetchJWKS(ctx context.Context, client *http.Client, jwksURI string) (jwk.Set, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("jwk.Fetch: failed to create new request: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwk.Fetch: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwk.Fetch: request returned status %d, expected 200", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("jwk.Fetch: failed to read response body for %q: %w", jwksURI, err)
	}

	return parseJWKS(body, func(b []byte) (jwk.Set, error) {
		return jwk.Parse(b)
	})
}

// parseJWKS parses a JWKS. A JWKS that parses is returned as is. If it does not parse and it holds
// keys of a type that jwx does not support, those keys are left out and the rest is parsed again,
// so that they do not prevent the other keys in the set from being used. Any other problem, such
// as a malformed key of a supported type, still fails. In every case in which the set is not
// returned, the error is the one of the original parse, as before keys were left out. This also
// keeps the key index in that error pointing into the JWKS as it was received.
//
// Leaving keys out can reduce the set to a single key. The validator passes
// jws.WithUseDefault(true) when it verifies against a set, so that key then verifies tokens that
// have no "kid". The signature still has to verify.
func parseJWKS(body []byte, parse func([]byte) (jwk.Set, error)) (jwk.Set, error) {
	set, err := parse(body)
	if err == nil {
		return set, nil
	}

	filtered, ok := withoutUnsupportedKeyTypes(body)
	if !ok {
		return nil, err
	}

	set, filteredErr := parse(filtered)
	if filteredErr != nil || set.Len() == 0 {
		return nil, err
	}

	return set, nil
}

// withoutUnsupportedKeyTypes returns the JWKS without the keys that have a "kty" that jwx does not
// know. It reports false when there is nothing to leave out, in which case the JWKS is not
// returned. Entries that are not a JSON object or that have no, a null or an empty "kty" are kept,
// so that they still make the JWKS fail to parse. A JWKS in which "keys" is not found exactly once
// is not touched either: jwx reads every "keys" member, so which one to filter would be ambiguous.
func withoutUnsupportedKeyTypes(body []byte) ([]byte, bool) {
	entries, ok := keysMember(body)
	if !ok {
		return nil, false
	}

	kept := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		var header struct {
			KeyType *string `json:"kty"`
		}
		if err := json.Unmarshal(entry, &header); err == nil && header.KeyType != nil && *header.KeyType != "" {
			if _, known := jwa.LookupKeyType(*header.KeyType); !known {
				continue
			}
		}
		kept = append(kept, entry)
	}
	if len(kept) == len(entries) {
		return nil, false
	}

	return []byte(`{"keys":[` + string(bytes.Join(kept, []byte(","))) + `]}`), true
}

// keysMember returns the entries of the "keys" member of a JWKS. It reports false when the JWKS is
// not a complete JSON object, when "keys" is not a list, or when "keys" is not present exactly once.
func keysMember(body []byte) ([]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}

	var entries []json.RawMessage
	var found bool
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return nil, false
		}

		if name == "keys" {
			if found {
				return nil, false
			}
			found = true
			if err := dec.Decode(&entries); err != nil {
				return nil, false
			}
			continue
		}

		// Decoded the way jwx decodes the other members, so that a value jwx rejects, such as a
		// number that does not fit a float64, is not skipped over here.
		var skipped any
		if err := dec.Decode(&skipped); err != nil {
			return nil, false
		}
	}

	// The loop ends at the closing brace, but also at the end of the input. A document that is cut
	// off must not be filtered into one that parses, so require the brace. Data after it is not
	// looked at, as jwx does not either.
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, false
	}

	return entries, found
}

// jwxCache wraps jwx's Cache to implement our Cache interface with proper concurrency handling.
// This adapter allows us to swap out the underlying cache implementation.
type jwxCache struct {
	httpClient                  *http.Client
	cacheMu                     sync.RWMutex
	cache                       map[string]*cachedJWKS
	refreshTTL                  time.Duration
	unknownKeyIDRefetchInterval time.Duration
	unknownKeyIDRefetches       singleflight.Group // Keyed by JWKS URI
}

type cachedJWKS struct {
	set                     jwk.Set
	expiresAt               time.Time
	refreshAt               time.Time   // Proactive refresh threshold (80% of TTL)
	refreshing              atomic.Bool // Prevents multiple background refreshes
	fetchMu                 sync.Mutex  // Ensures only one fetch per URI at a time
	lastUnknownKeyIDRefetch time.Time   // Guarded by cacheMu
}

func (c *jwxCache) Get(ctx context.Context, jwksURI string) (KeySet, error) {
	now := time.Now()

	// Fast path: check if we have a valid cached entry
	c.cacheMu.RLock()
	cached, exists := c.cache[jwksURI]
	if exists && now.Before(cached.expiresAt) {
		// Cache hit - read while holding lock to avoid race
		result := cached.set
		shouldRefresh := now.After(cached.refreshAt)
		c.cacheMu.RUnlock()

		// Trigger background refresh if in refresh window and not already refreshing
		if shouldRefresh && cached.refreshing.CompareAndSwap(false, true) {
			// Detach from the request's cancellation so the refresh is not aborted
			// when the request completes, while keeping its context values.
			go c.backgroundRefresh(context.WithoutCancel(ctx), jwksURI, cached)
		}

		if keyID, ok := validator.KeyIDFromContext(ctx); ok && keyID != "" && c.unknownKeyIDRefetchInterval > 0 {
			if _, found := result.LookupKeyID(keyID); !found {
				return c.refetchForUnknownKeyID(ctx, jwksURI, cached, keyID)
			}
		}

		return result, nil
	}
	c.cacheMu.RUnlock()

	// Cache miss or expired - need to fetch
	// Ensure the entry exists before we lock it
	if !exists {
		c.cacheMu.Lock()
		cached, exists = c.cache[jwksURI]
		if !exists {
			cached = &cachedJWKS{}
			c.cache[jwksURI] = cached
		}
		c.cacheMu.Unlock()
	}

	// Lock the specific URI's fetch mutex to prevent concurrent fetches
	cached.fetchMu.Lock()
	defer cached.fetchMu.Unlock()

	// Refresh timestamp after acquiring lock - the original `now` may be stale
	// if we waited for another goroutine that already refreshed the cache.
	now = time.Now()

	// Double-check after acquiring fetch lock - another goroutine may have fetched
	// Must also check with cacheMu.RLock to avoid race with writes
	c.cacheMu.RLock()
	isValid := now.Before(cached.expiresAt)
	result := cached.set
	c.cacheMu.RUnlock()

	if isValid {
		return result, nil
	}

	// Fetch fresh JWKS from network
	set, cacheTTL, err := c.fetchWithCacheControl(ctx, jwksURI)
	if err != nil {
		return nil, fmt.Errorf("could not fetch JWKS: %w", err)
	}

	c.store(cached, set, cacheTTL, now)

	return set, nil
}

// refetchForUnknownKeyID refetches the JWKS when a token's kid is not in the cached set, so that
// a key added by the issuer is picked up before the cache expires. Concurrent requests share one
// refetch, which is detached from their cancellation so that it always completes and lands in the
// cache. The refetch is rate limited per JWKS URI and recorded even when it fails, so that a
// struggling IdP is not hit repeatedly. A rate limited request, or a failed refetch, is served the
// cached set.
func (c *jwxCache) refetchForUnknownKeyID(ctx context.Context, jwksURI string, cached *cachedJWKS, keyID string) (jwk.Set, error) {
	c.cacheMu.RLock()
	_, alreadyCached := cached.set.LookupKeyID(keyID)
	rateLimited := time.Since(cached.lastUnknownKeyIDRefetch) < c.unknownKeyIDRefetchInterval
	c.cacheMu.RUnlock()

	if !alreadyCached && !rateLimited {
		refetched := c.unknownKeyIDRefetches.DoChan(jwksURI, func() (any, error) {
			c.refetchUnderFetchLock(context.WithoutCancel(ctx), jwksURI, cached, keyID)
			return nil, nil
		})

		select {
		case <-refetched:
		case <-ctx.Done():
			return nil, fmt.Errorf("could not refetch JWKS: %w", ctx.Err())
		}
	}

	c.cacheMu.RLock()
	defer c.cacheMu.RUnlock()

	return cached.set, nil
}

func (c *jwxCache) refetchUnderFetchLock(ctx context.Context, jwksURI string, cached *cachedJWKS, keyID string) {
	cached.fetchMu.Lock()
	defer cached.fetchMu.Unlock()

	c.cacheMu.RLock()
	_, alreadyCached := cached.set.LookupKeyID(keyID)
	rateLimited := time.Since(cached.lastUnknownKeyIDRefetch) < c.unknownKeyIDRefetchInterval
	c.cacheMu.RUnlock()
	if alreadyCached || rateLimited {
		return
	}

	ctx, cancel := context.WithTimeout(ctx, detachedFetchTimeout)
	defer cancel()

	set, cacheTTL, err := c.fetchWithCacheControl(ctx, jwksURI)
	if err == nil {
		c.store(cached, set, cacheTTL, time.Now())
	}

	c.cacheMu.Lock()
	cached.lastUnknownKeyIDRefetch = time.Now()
	c.cacheMu.Unlock()
}

// store caches the set, respecting Cache-Control max-age from the JWKS endpoint.
// - If max-age > configured TTL: extend to max-age (provider allows longer caching)
// - If max-age < configured TTL: shorten to max-age (provider needs faster rotation, e.g. key rollover)
// - If no Cache-Control header: use configured TTL as-is
func (c *jwxCache) store(cached *cachedJWKS, set jwk.Set, cacheTTL time.Duration, now time.Time) {
	effectiveTTL := c.refreshTTL
	if cacheTTL > 0 {
		effectiveTTL = cacheTTL
	}

	// Update cache - must hold cacheMu to synchronize with readers in fast path
	c.cacheMu.Lock()
	cached.set = set
	cached.expiresAt = now.Add(effectiveTTL)
	cached.refreshAt = now.Add(effectiveTTL * 4 / 5) // Refresh at 80% of TTL
	c.cacheMu.Unlock()
}

// fetchWithCacheControl fetches JWKS and extracts TTL from Cache-Control headers.
// Returns the JWKS set, the TTL (or 0 if not present), and any error.
func (c *jwxCache) fetchWithCacheControl(ctx context.Context, jwksURI string) (jwk.Set, time.Duration, error) {
	// Create HTTP request
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to create request: %w", err)
	}

	// Execute HTTP request
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("request returned status %d, expected 200", resp.StatusCode)
	}

	// Parse Cache-Control header for max-age directive
	var cacheTTL time.Duration
	if cacheControl := resp.Header.Get("Cache-Control"); cacheControl != "" {
		cacheTTL = parseCacheControl(cacheControl)
	}

	// Limit response body size to prevent memory exhaustion attacks
	// 1MB is generous for JWKS (typically <10KB)
	limitedBody := io.LimitReader(resp.Body, 1*1024*1024)

	body, err := io.ReadAll(limitedBody)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to parse JWKS: %w", err)
	}

	// Keys of a type that jwx does not support are left out, so that they do not prevent
	// the other keys in the set from being used.
	set, err := parseJWKS(body, func(b []byte) (jwk.Set, error) {
		return jwk.ParseReader(bytes.NewReader(b))
	})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to parse JWKS: %w", err)
	}

	return set, cacheTTL, nil
}

// parseCacheControl extracts max-age from Cache-Control header with security validation.
// Returns 0 if max-age is not present, invalid, or unreasonable.
//
// Security limits:
//   - Minimum: 1 second (prevents rapid refresh attacks)
//   - Maximum: 7 days (prevents indefinite caching)
//   - Only accepts positive integers
func parseCacheControl(cacheControl string) time.Duration {
	const (
		maxAgePrefix = "max-age="
		minTTL       = 1 * time.Second    // Prevent rapid refresh attacks
		maxTTL       = 7 * 24 * time.Hour // Prevent indefinite caching (7 days)
	)

	// Split by comma to handle multiple directives
	// Handles: "max-age=3600", "public, max-age=3600", "max-age=3600, must-revalidate"
	directives := strings.Split(cacheControl, ",")
	for _, directive := range directives {
		directive = strings.TrimSpace(directive)
		if strings.HasPrefix(directive, maxAgePrefix) {
			ageStr := strings.TrimPrefix(directive, maxAgePrefix)
			seconds, err := strconv.ParseInt(ageStr, 10, 64)
			if err != nil || seconds <= 0 {
				continue // Invalid format or negative value
			}

			ttl := time.Duration(seconds) * time.Second

			// Validate TTL is within reasonable bounds
			if ttl < minTTL || ttl > maxTTL {
				return 0 // Reject unreasonable values
			}

			return ttl
		}
	}

	return 0 // No valid max-age directive found
}

// backgroundRefresh refreshes JWKS in the background without blocking requests.
// This prevents cache expiry from blocking requests by proactively refreshing
// when the cache reaches 80% of its TTL.
func (c *jwxCache) backgroundRefresh(ctx context.Context, jwksURI string, cached *cachedJWKS) {
	defer cached.refreshing.Store(false)

	cached.fetchMu.Lock()
	defer cached.fetchMu.Unlock()

	c.cacheMu.RLock()
	alreadyRefreshed := time.Now().Before(cached.refreshAt)
	c.cacheMu.RUnlock()
	if alreadyRefreshed {
		return
	}

	// Bound the background refresh with its own timeout. ctx is detached from the
	// request's cancellation by the caller, so only this timeout applies.
	ctx, cancel := context.WithTimeout(ctx, detachedFetchTimeout)
	defer cancel()

	// Fetch fresh JWKS
	set, cacheTTL, err := c.fetchWithCacheControl(ctx, jwksURI)
	if err != nil {
		return
	}

	c.store(cached, set, cacheTTL, time.Now())
}

// CachingProvider handles getting JWKS from the specified IssuerURL
// and caching them using an underlying cache implementation.
// It exposes KeyFunc which adheres to the keyFunc signature that the Validator requires.
// The cache automatically handles background refresh and concurrency.
type CachingProvider struct {
	cache      Cache
	issuerURL  *url.URL
	httpClient *http.Client

	// strictJWKSURIOrigin enables strict validation that jwks_uri shares the
	// same scheme+host as the issuer URL during OIDC discovery.
	strictJWKSURIOrigin bool

	// JWKS URI discovery - lazily initialized and cached.
	// Uses mutex + discovered flag instead of sync.Once so that transient
	// discovery failures (network blips, DNS timeouts, IdP 503s) can be
	// retried on subsequent requests instead of permanently breaking the provider.
	jwksURIMu  sync.Mutex
	jwksURI    string
	discovered bool // true once discovery has succeeded
}

// NewCachingProvider builds and returns a new CachingProvider.
// The cache automatically handles background refresh.
//
// Accepts both ProviderOption and CachingProviderOption types, so you can use
// common options like WithIssuerURL, WithCustomJWKSURI, and WithCustomClient
// without any wrapper.
//
// Required options:
//   - WithIssuerURL: OIDC issuer URL for JWKS discovery
//
// Optional options:
//   - WithCacheTTL: Cache refresh interval (default: 15 minutes)
//   - WithCustomJWKSURI: Custom JWKS URI (skips discovery)
//   - WithCustomClient: Custom HTTP client
//   - WithCache: Custom cache implementation
//   - WithUnknownKeyIDRefetchInterval: Minimum interval between refetches for an unknown kid (default: 5 minutes, 0 disables)
//
// Example:
//
//	provider, err := jwks.NewCachingProvider(
//	    jwks.WithIssuerURL(issuerURL),        // ProviderOption - works directly!
//	    jwks.WithCacheTTL(5*time.Minute),     // CachingProviderOption
//	    jwks.WithCustomClient(myHTTPClient),  // ProviderOption - works directly!
//	)
//
// Returns an error if the cache cannot be initialized.
func NewCachingProvider(opts ...any) (*CachingProvider, error) {
	config := &cachingProviderConfig{
		httpClient:                  &http.Client{Timeout: 30 * time.Second},
		cacheTTL:                    15 * time.Minute, // Default to 15 minutes
		unknownKeyIDRefetchInterval: 5 * time.Minute,
	}

	// Apply all options with type switching to support both option types
	for _, opt := range opts {
		switch v := opt.(type) {
		case CachingProviderOption:
			// Native CachingProviderOption - apply directly
			if err := v(config); err != nil {
				return nil, fmt.Errorf("invalid option: %w", err)
			}
		case ProviderOption:
			// ProviderOption - convert to CachingProviderOption
			tempProvider := &Provider{}
			if err := v(tempProvider); err != nil {
				return nil, fmt.Errorf("invalid option: %w", err)
			}

			// Transfer values from Provider to cachingProviderConfig
			if tempProvider.IssuerURL != nil {
				config.issuerURL = tempProvider.IssuerURL
			}
			if tempProvider.CustomJWKSURI != nil {
				config.customJWKSURI = tempProvider.CustomJWKSURI
			}
			if tempProvider.Client != nil {
				config.httpClient = tempProvider.Client
			}
		default:
			return nil, fmt.Errorf("invalid option type: %T (must be ProviderOption or CachingProviderOption)", opt)
		}
	}

	// Validate required fields
	if config.issuerURL == nil {
		return nil, fmt.Errorf("issuer URL is required (use WithIssuerURL)")
	}

	cp := &CachingProvider{
		issuerURL:           config.issuerURL,
		httpClient:          config.httpClient,
		strictJWKSURIOrigin: config.strictJWKSURIOrigin,
	}

	// Pre-set JWKS URI if custom URI provided
	if config.customJWKSURI != nil {
		cp.jwksURI = config.customJWKSURI.String()
	}

	// Use custom cache if provided, otherwise create default jwx cache
	if config.cache != nil {
		cp.cache = config.cache
	} else {
		// Initialize default jwx cache adapter with simple in-memory caching
		cp.cache = &jwxCache{
			httpClient:                  config.httpClient,
			cache:                       make(map[string]*cachedJWKS),
			refreshTTL:                  config.cacheTTL,
			unknownKeyIDRefetchInterval: config.unknownKeyIDRefetchInterval,
		}
	}

	return cp, nil
}

// discoverJWKSURI discovers the JWKS URI from the well-known endpoint.
// Uses mutex + discovered flag so that transient failures (network blips, IdP 503s)
// allow retry on subsequent requests, unlike sync.Once which marks as "done" even on error.
// Performs MCD double-validation: ensures metadata's issuer matches expected issuer.
func (c *CachingProvider) discoverJWKSURI(ctx context.Context) error {
	c.jwksURIMu.Lock()
	defer c.jwksURIMu.Unlock()

	// Another goroutine may have completed discovery while we waited for the lock.
	if c.discovered {
		return nil
	}

	// Fetch OIDC discovery metadata with MCD double-validation
	discoveryOpts := oidc.DiscoveryOptions{
		StrictJWKSURIOrigin: c.strictJWKSURIOrigin,
	}
	wkEndpoints, err := oidc.GetWellKnownEndpointsFromIssuerURL(
		ctx,
		c.httpClient,
		*c.issuerURL,
		c.issuerURL.String(),
		discoveryOpts,
	)
	if err != nil {
		// Do NOT set discovered=true on failure, allowing retry on next request.
		return fmt.Errorf("failed to discover JWKS URI: %w", err)
	}

	c.jwksURI = wkEndpoints.JWKSURI
	c.discovered = true
	return nil
}

// getJWKSURI returns the JWKS URI, discovering it if necessary.
func (c *CachingProvider) getJWKSURI(ctx context.Context) (string, error) {
	// Fast path: URI already set (custom URI or already discovered)
	c.jwksURIMu.Lock()
	uri := c.jwksURI
	c.jwksURIMu.Unlock()

	if uri != "" {
		return uri, nil
	}

	// Slow path: discover URI (retryable on transient failure)
	if err := c.discoverJWKSURI(ctx); err != nil {
		return "", err
	}

	c.jwksURIMu.Lock()
	uri = c.jwksURI
	c.jwksURIMu.Unlock()

	return uri, nil
}

// KeyFunc adheres to the keyFunc signature that the Validator requires.
// While it returns an interface to adhere to keyFunc, as long as the
// error is nil the type will be jwk.Set.
//
// This method is thread-safe and optimized for concurrent access.
func (c *CachingProvider) KeyFunc(ctx context.Context) (any, error) {
	// Get JWKS URI (with lazy discovery and caching)
	jwksURI, err := c.getJWKSURI(ctx)
	if err != nil {
		return nil, err
	}

	// Get from cache (implements automatic refresh)
	return c.cache.Get(ctx, jwksURI)
}
