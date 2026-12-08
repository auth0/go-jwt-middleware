package validator

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Option is how options for the Validator are set up.
// Options return errors to enable validation during construction.
type Option func(*Validator) error

// WithKeyFunc sets the function that provides the key for token verification.
// This is a required option.
//
// The keyFunc is called during token validation to retrieve the key(s) used
// to verify the token signature. For JWKS-based validation, use jwks.Provider.KeyFunc.
func WithKeyFunc(keyFunc func(context.Context) (any, error)) Option {
	return func(v *Validator) error {
		if keyFunc == nil {
			return errors.New("keyFunc cannot be nil")
		}
		v.keyFunc = keyFunc
		return nil
	}
}

// WithAlgorithm sets the signature algorithm that tokens must use.
// This is a required option.
//
// Supported algorithms: RS256, RS384, RS512, ES256, ES384, ES512,
// PS256, PS384, PS512, HS256, HS384, HS512, EdDSA.
func WithAlgorithm(algorithm SignatureAlgorithm) Option {
	return func(v *Validator) error {
		if len(v.allowedAlgorithms) > 0 {
			return errors.New("cannot use WithAlgorithm with WithAlgorithms")
		}
		if _, ok := allowedSigningAlgorithms[algorithm]; !ok {
			return fmt.Errorf("unsupported signature algorithm: %s", algorithm)
		}
		v.allowedAlgorithms = []SignatureAlgorithm{algorithm}
		return nil
	}
}

// WithAlgorithms sets multiple signature algorithms that tokens may use.
// This is useful for mixed-algorithm MCD (Multiple Custom Domains) scenarios
// where different issuers use different algorithms (e.g., RS256 + HS256).
//
// Tokens will be validated against the allowed list before signature verification.
// Cannot be used with WithAlgorithm — they are mutually exclusive.
//
// Supported algorithms: RS256, RS384, RS512, ES256, ES384, ES512,
// PS256, PS384, PS512, HS256, HS384, HS512, EdDSA.
func WithAlgorithms(algorithms []SignatureAlgorithm) Option {
	return func(v *Validator) error {
		if len(v.allowedAlgorithms) > 0 {
			return errors.New("cannot use WithAlgorithms with WithAlgorithm")
		}
		if len(algorithms) == 0 {
			return errors.New("algorithms list cannot be empty")
		}
		for i, alg := range algorithms {
			if _, ok := allowedSigningAlgorithms[alg]; !ok {
				return fmt.Errorf("unsupported signature algorithm at index %d: %s", i, alg)
			}
		}
		v.allowedAlgorithms = algorithms
		return nil
	}
}

// WithIssuer sets a single expected issuer claim (iss) for token validation.
// This is a required option (use either WithIssuer, WithIssuers, or WithIssuersResolver, not multiple).
//
// The issuer URL should match the iss claim in the JWT. Tokens with a
// different issuer will be rejected.
//
// Cannot be used with WithIssuersResolver.
func WithIssuer(issuerURL string) Option {
	return func(v *Validator) error {
		if issuerURL == "" {
			return errors.New("issuer cannot be empty")
		}
		if v.issuersResolver != nil {
			return errors.New("cannot use WithIssuer with WithIssuersResolver")
		}
		// Optional: Validate URL format
		if _, err := url.Parse(issuerURL); err != nil {
			return fmt.Errorf("invalid issuer URL: %w", err)
		}
		v.expectedIssuers = []string{issuerURL}
		return nil
	}
}

// WithIssuers sets multiple expected issuer claims (iss) for token validation.
// This is a required option (use either WithIssuer, WithIssuers, or WithIssuersResolver, not multiple).
//
// The token must contain one of the specified issuers. Tokens without
// any matching issuer will be rejected.
//
// Cannot be used with WithIssuersResolver.
func WithIssuers(issuers []string) Option {
	return func(v *Validator) error {
		if len(issuers) == 0 {
			return errors.New("issuers cannot be empty")
		}
		if v.issuersResolver != nil {
			return errors.New("cannot use WithIssuers with WithIssuersResolver")
		}
		for i, iss := range issuers {
			if iss == "" {
				return fmt.Errorf("issuer at index %d cannot be empty", i)
			}
			// Validate URL format
			if _, err := url.Parse(iss); err != nil {
				return fmt.Errorf("invalid issuer URL at index %d: %w", i, err)
			}
		}
		v.expectedIssuers = issuers
		return nil
	}
}

// WithIssuersResolver sets a dynamic issuer resolution function for token validation.
// This option allows issuers to be determined at request time based on the request context.
//
// The resolver function receives the request context and should return a list of allowed issuers.
// This enables use cases like:
//   - Multiple custom domains of one Auth0 tenant (resolve issuers based on brand or host from context)
//   - Database-backed issuer lists
//   - Dynamic issuer allowlists
//
// IMPORTANT: The resolver function must be:
//   - Thread-safe (called concurrently by multiple requests)
//   - Fast (< 5ms recommended - implement caching if needed)
//   - Secure (validate and sanitize any data from context)
//
// Security note: The issuer value available via IssuerFromContext at the time
// the resolver is called comes from the unverified token claims. Resolvers
// should only use it for comparison against an allowlist. Do not use it for
// logging, metrics, database queries, or any operation with side effects,
// as this could enable log injection or oracle attacks.
//
// Cannot be used with WithIssuer or WithIssuers - they are mutually exclusive.
//
// Example with caching:
//
//	validator.New(
//	    validator.WithIssuersResolver(func(ctx context.Context) ([]string, error) {
//	        brand := BrandFromContext(ctx)
//
//	        // Check cache first (user-managed caching)
//	        if cached, err := redis.Get("issuers:"+brand).Result(); err == nil {
//	            return parseIssuers(cached), nil
//	        }
//
//	        // Fallback to database query
//	        issuers, err := db.GetIssuers(ctx, brand)
//	        if err != nil {
//	            return nil, err
//	        }
//
//	        // Cache for next request
//	        redis.Set("issuers:"+brand, format(issuers), 5*time.Minute)
//	        return issuers, nil
//	    }),
//	    // ... other options
//	)
func WithIssuersResolver(resolver func(ctx context.Context) ([]string, error)) Option {
	return func(v *Validator) error {
		if resolver == nil {
			return errors.New("resolver cannot be nil")
		}
		if len(v.expectedIssuers) > 0 {
			return errors.New("cannot use WithIssuersResolver with WithIssuer/WithIssuers")
		}
		v.issuersResolver = resolver
		return nil
	}
}

// WithAudience sets a single expected audience claim (aud) for token validation.
// This is a required option (use either WithAudience or WithAudiences, not both).
//
// The audience should match one of the aud claims in the JWT. Tokens without
// a matching audience will be rejected.
func WithAudience(audience string) Option {
	return func(v *Validator) error {
		if audience == "" {
			return errors.New("audience cannot be empty")
		}
		v.expectedAudiences = []string{audience}
		return nil
	}
}

// WithAudiences sets multiple expected audience claims (aud) for token validation.
// This is a required option (use either WithAudience or WithAudiences, not both).
//
// The token must contain at least one of the specified audiences. Tokens without
// any matching audience will be rejected.
func WithAudiences(audiences []string) Option {
	return func(v *Validator) error {
		if len(audiences) == 0 {
			return errors.New("audiences cannot be empty")
		}
		for i, aud := range audiences {
			if aud == "" {
				return fmt.Errorf("audience at index %d cannot be empty", i)
			}
		}
		v.expectedAudiences = audiences
		return nil
	}
}

// WithAllowedTypes sets the JOSE "typ" header values that tokens may carry.
// This is optional and disabled by default.
//
// When set, ValidateToken rejects any token whose protected typ header is
// missing, empty, or not in the allowed list. The check runs right after the
// algorithm check and before the issuer is resolved or any key is fetched.
// When not set, the typ header is not inspected at all.
//
// Matching is case-insensitive, and an "application/" prefix is ignored on
// both sides (RFC 7515 Section 4.1.9). The values "at+jwt", "AT+JWT",
// "application/at+jwt" and "Application/AT+JWT" are all equivalent. Whitespace
// and media type parameters (for example ";x=1") are not stripped, so a token
// typ that carries them will not match.
//
// Use this to enforce the JWT access token profile of RFC 9068, where access
// tokens carry typ "at+jwt":
//
//	validator.WithAllowedTypes([]string{"at+jwt"})
//
// Things to know before enabling it:
//   - Auth0's default access tokens use typ "JWT". Enabling this option only
//     works for APIs that use the RFC 9068 Access Token Profile, which issues
//     tokens with typ "at+jwt". Otherwise every token will be rejected.
//   - One policy applies to every issuer this validator accepts. It cannot be
//     set per issuer.
//   - It does not affect DPoP proof validation, which always requires its own
//     typ of "dpop+jwt".
func WithAllowedTypes(types []string) Option {
	return func(v *Validator) error {
		if len(types) == 0 {
			return errors.New("allowed types cannot be empty")
		}
		normalized := make([]string, 0, len(types))
		for i, typ := range types {
			if typ == "" {
				return fmt.Errorf("allowed type at index %d cannot be empty", i)
			}
			if strings.ToLower(typ) == mediaTypePrefix {
				return fmt.Errorf("allowed type at index %d has no subtype", i)
			}
			normalized = append(normalized, normalizeType(typ))
		}
		// Store a normalized copy so later changes to the caller's slice
		// cannot affect the validator.
		v.allowedTypes = normalized
		return nil
	}
}

// WithAllowedClockSkew sets the allowed clock skew for time-based claims.
//
// This allows for some tolerance when validating exp, nbf, and iat claims
// to account for clock differences between systems. If not set, the default
// is 0 (no clock skew allowed).
func WithAllowedClockSkew(skew time.Duration) Option {
	return func(v *Validator) error {
		if skew < 0 {
			return errors.New("clock skew cannot be negative")
		}
		v.allowedClockSkew = skew
		return nil
	}
}

// WithRegisteredClaimsValidator sets a validation function that runs against the
// registered claims (iss, sub, aud, exp, nbf, iat, jti) after standard validation
// (issuer and audience checks) has passed.
//
// Use this for enforcing constraints on registered claims beyond the built-in
// issuer and audience checks. For example: requiring subject presence, validating
// subject format, requiring expiry, or checking JTI against a revocation list.
//
// Only one registered claims validator can be set. If called multiple times,
// the last one wins.
//
// Example:
//
//	validator.New(
//	    // ... other options
//	    validator.WithRegisteredClaimsValidator(func(claims validator.RegisteredClaims) error {
//	        if claims.Subject == "" {
//	            return errors.New("subject is required")
//	        }
//	        if claims.Expiry == 0 {
//	            return errors.New("expiry is required")
//	        }
//	        return nil
//	    }),
//	)
func WithRegisteredClaimsValidator(fn func(claims RegisteredClaims) error) Option {
	return func(v *Validator) error {
		if fn == nil {
			return errors.New("registered claims validator function cannot be nil")
		}
		v.registeredClaimsValidator = fn
		return nil
	}
}

// WithMaxActorChainDepth sets the maximum number of nested actors allowed in an
// act (actor) claim for tokens issued via On-Behalf-Of / Token Exchange
// (RFC 8693). A token whose delegation chain nests more actors than this is
// rejected with an invalid_claims validation error.
//
// The depth limit is primarily enforced by the authorization server at issuance
// time. This option lets you re-check it during verification as a defensive
// measure. If not set, the default is defaultMaxActorChainDepth (5), matching
// the Auth0 issuer limit.
//
// The depth must be a positive value. Passing zero or a negative value returns
// an error during construction.
func WithMaxActorChainDepth(depth int) Option {
	return func(v *Validator) error {
		if depth <= 0 {
			return errors.New("max actor chain depth must be a positive value")
		}
		v.maxActorChainDepth = depth
		return nil
	}
}

// WithCustomClaims sets a function that returns a CustomClaims object
// for unmarshalling and validation.
//
// The function is called during construction to validate it returns a non-nil
// value, and then called for each token validation to create a new instance.
//
// Using generics allows you to return your concrete claims type directly
// without needing to explicitly cast to the CustomClaims interface.
//
// IMPORTANT: The function must be:
//   - Thread-safe (called concurrently by multiple requests)
//   - Idempotent (returns a new instance each time, no shared state)
//   - Fast (called on every token validation)
//   - Panic-free (panics will crash the request handler)
//
// Example:
//
//	validator.New(
//	    // ... other options
//	    validator.WithCustomClaims(func() *MyClaims {
//	        return &MyClaims{}  // No interface cast needed
//	    }),
//	)
func WithCustomClaims[T CustomClaims](f func() T) Option {
	return func(v *Validator) error {
		if f == nil {
			return errors.New("custom claims function cannot be nil")
		}

		// Wrap to return interface type for internal storage
		// Note: The function can return nil at runtime for conditional custom claims,
		// which is handled by customClaimsExist() during validation
		v.customClaims = func() CustomClaims {
			return f()
		}

		return nil
	}
}
