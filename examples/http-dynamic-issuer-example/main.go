package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"sync"
	"time"

	jwtmiddleware "github.com/auth0/go-jwt-middleware/v3"
	"github.com/auth0/go-jwt-middleware/v3/jwks"
	"github.com/auth0/go-jwt-middleware/v3/validator"
)

// brandContextKey is the key for storing brand ID in request context
type brandContextKey struct{}

// issuerCache provides simple in-memory caching for issuer resolution
type issuerCache struct {
	mu    sync.RWMutex
	cache map[string]cacheEntry
	ttl   time.Duration
}

type cacheEntry struct {
	issuers   []string
	expiresAt time.Time
}

func newIssuerCache(ttl time.Duration) *issuerCache {
	return &issuerCache{
		cache: make(map[string]cacheEntry),
		ttl:   ttl,
	}
}

func (c *issuerCache) get(brandID string) ([]string, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	entry, exists := c.cache[brandID]
	if !exists || time.Now().After(entry.expiresAt) {
		return nil, false
	}

	return entry.issuers, true
}

func (c *issuerCache) set(brandID string, issuers []string) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.cache[brandID] = cacheEntry{
		issuers:   issuers,
		expiresAt: time.Now().Add(c.ttl),
	}
}

// Database mock - in production, this would query your actual database
var brandDatabase = map[string][]string{
	"brand1": {
		"https://auth.brand-a.example.com/",
	},
	"brand2": {
		"https://auth.brand-b.example.com/",
	},
	"brand3": {
		"https://auth.brand-c.example.com/",
		"https://auth-legacy.brand-c.example.com/", // Migration scenario: accepting from both domains
	},
}

// getBrandIssuersFromDB simulates a database query
// In production, replace this with actual database call
func getBrandIssuersFromDB(ctx context.Context, brandID string) ([]string, error) {
	// Simulate database query latency
	time.Sleep(10 * time.Millisecond)

	issuers, exists := brandDatabase[brandID]
	if !exists {
		return nil, nil // Return empty list for unknown brands
	}

	return issuers, nil
}

var handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	// Modern type-safe claims retrieval using generics
	claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
	if err != nil {
		http.Error(w, "failed to get validated claims", http.StatusInternalServerError)
		return
	}

	if len(claims.RegisteredClaims.Subject) == 0 {
		http.Error(w, "subject in JWT claims was empty", http.StatusBadRequest)
		return
	}

	// Get brand ID from context (set by brandMiddleware)
	brandID, _ := r.Context().Value(brandContextKey{}).(string)

	response := map[string]any{
		"brand":   brandID,
		"issuer":  claims.RegisteredClaims.Issuer,
		"subject": claims.RegisteredClaims.Subject,
		"claims":  claims,
	}

	payload, err := json.Marshal(response)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.Write(payload)
})

// brandMiddleware extracts brand ID from request headers
// In production, this might extract from subdomain, path, or custom header
func brandMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Extract brand from X-Brand-ID header
		brandID := r.Header.Get("X-Brand-ID")
		if brandID == "" {
			http.Error(w, "X-Brand-ID header is required", http.StatusBadRequest)
			return
		}

		// Add brand to request context
		ctx := context.WithValue(r.Context(), brandContextKey{}, brandID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func setupHandler(audience []string) http.Handler {
	// Initialize issuer cache with 5 minute TTL
	cache := newIssuerCache(5 * time.Minute)

	// Use MultiIssuerProvider for automatic JWKS routing
	provider, err := jwks.NewMultiIssuerProvider(
		jwks.WithMultiIssuerCacheTTL(5 * time.Minute),
	)
	if err != nil {
		log.Fatalf("failed to create multi-issuer jwks provider: %v", err)
	}

	// Dynamic issuer resolver with caching
	issuerResolver := func(ctx context.Context) ([]string, error) {
		// Extract brand ID from context
		brandID, ok := ctx.Value(brandContextKey{}).(string)
		if !ok {
			return nil, nil // No brand in context
		}

		// Check cache first (fast path)
		if cachedIssuers, found := cache.get(brandID); found {
			log.Printf("[Cache HIT] Brand %s: %v", brandID, cachedIssuers)
			return cachedIssuers, nil
		}

		// Cache miss - query database (slow path)
		log.Printf("[Cache MISS] Querying database for brand %s", brandID)
		issuers, err := getBrandIssuersFromDB(ctx, brandID)
		if err != nil {
			return nil, err
		}

		// Cache the result for next request
		if len(issuers) > 0 {
			cache.set(brandID, issuers)
			log.Printf("[Database] Brand %s: %v (cached for 5m)", brandID, issuers)
		} else {
			log.Printf("[Database] Brand %s: no issuers configured", brandID)
		}

		return issuers, nil
	}

	// Set up the validator with dynamic issuer resolution
	jwtValidator, err := validator.New(
		validator.WithKeyFunc(provider.KeyFunc),
		validator.WithAlgorithm(validator.RS256),
		validator.WithIssuersResolver(issuerResolver), // Dynamic resolution
		validator.WithAudiences(audience),
	)
	if err != nil {
		log.Fatalf("failed to set up the validator: %v", err)
	}

	// Set up the middleware
	middleware, err := jwtmiddleware.New(
		jwtmiddleware.WithValidator(jwtValidator),
	)
	if err != nil {
		log.Fatalf("failed to set up the middleware: %v", err)
	}

	// Chain middlewares: brand extraction -> JWT validation -> handler
	return brandMiddleware(middleware.CheckJWT(handler))
}

func main() {
	mainHandler := setupHandler([]string{"<your api identifier>"})

	log.Println("Server listening on http://localhost:3000")
	log.Println("Dynamic issuer resolution enabled with in-memory caching")
	log.Println("")
	log.Println("Configured brands:")
	for brandID, issuers := range brandDatabase {
		log.Printf("  %s: %v", brandID, issuers)
	}
	log.Println("")
	log.Println("Test with: curl -H 'X-Brand-ID: brand1' -H 'Authorization: Bearer YOUR_JWT' http://localhost:3000")

	if err := http.ListenAndServe("0.0.0.0:3000", mainHandler); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
