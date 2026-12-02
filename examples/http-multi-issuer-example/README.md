# Multi-Issuer JWT Validation Example

This example demonstrates how to validate JWTs from multiple issuers (custom domains of one Auth0 tenant) using a static list of allowed issuers.

## Use Cases

- Serving one Auth0 tenant through multiple custom domains (for example one per brand)
- Domain migrations supporting both old and new domains simultaneously

> **Single tenant limitation:** If your issuers are Auth0 domains, they must all be custom domains of the same Auth0 tenant. Connecting multiple Auth0 tenants to a single API is not supported.

## How It Works

This example uses the `MultiIssuerProvider` with a static list of allowed issuers:

```go
issuers := []string{
    "https://auth.brand-a.example.com/",
    "https://auth.brand-b.example.com/",
    "https://auth.brand-c.example.com/",
}

provider, _ := jwks.NewMultiIssuerProvider(
    jwks.WithMultiIssuerCacheTTL(5*time.Minute),
    // Default: caches up to 100 issuers (LRU eviction)
    // For 100+ issuers, consider Redis cache
)

jwtValidator, _ := validator.New(
    validator.WithKeyFunc(provider.KeyFunc),
    validator.WithAlgorithm(validator.RS256),
    validator.WithIssuers(issuers), // Multiple issuers
    validator.WithAudiences(audience),
)
```

## Key Features

- **Automatic JWKS Routing**: The `MultiIssuerProvider` automatically routes JWKS requests to the correct issuer
- **Security**: Issuer is validated BEFORE fetching JWKS (prevents SSRF attacks)
- **Performance**: Per-issuer JWKS caching with configurable TTL
- **Thread-Safe**: Safe for concurrent requests
- **Memory Management**: Default limit of 100 cached issuers with LRU eviction
- **Cache-Control Support**: Automatically respects HTTP Cache-Control headers from JWKS responses

## Scaling Recommendations

- **1-100 issuers**: Default settings work well (maxProviders=100)
- **100-1000 issuers**: Use Redis cache with `WithMultiIssuerCache()` and `WithMaxProviders(500)`
- **1000+ issuers**: Redis cache + `WithMaxProviders(1000)`, monitor metrics

## Running the Example

1. Update the issuer URLs and audience in `main.go`:
   ```go
   issuers := []string{
       "https://auth.brand-a.example.com/",
       "https://auth.brand-b.example.com/",
   }
   mainHandler := setupHandler(issuers, []string{"your-api-identifier"})
   ```

2. Run the server:
   ```bash
   go run main.go
   ```

3. Test with a JWT from any configured issuer:
   ```bash
   curl -H "Authorization: Bearer YOUR_JWT_TOKEN" http://localhost:3000
   ```

## Response Format

The API returns the validated claims including which issuer authenticated the token:

```json
{
  "issuer": "https://auth.brand-a.example.com/",
  "subject": "auth0|123456",
  "claims": {
    "RegisteredClaims": {
      "Issuer": "https://auth.brand-a.example.com/",
      "Subject": "auth0|123456",
      "Audience": ["your-api-identifier"]
    }
  }
}
```

## For Dynamic Issuer Resolution

If you need to determine issuers at runtime based on request context (e.g., from a database or brand header), see the [dynamic-issuer-example](../http-dynamic-issuer-example/).
