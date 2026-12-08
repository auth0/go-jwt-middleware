/*
Package validator provides JWT validation using the lestrrat-go/jwx v3 library.

This package implements the ValidateToken interface required by the middleware
and handles all aspects of JWT validation including signature verification,
registered claims validation, and custom claims support.

# Features

  - Signature verification using multiple algorithms (RS256, HS256, ES256, EdDSA, etc.)
  - Automatic validation of registered claims (iss, aud, exp, nbf, iat)
  - exp (expiration time) and nbf (not before) validated automatically - secure by default
  - Support for custom claims with validation logic
  - Clock skew tolerance for time-based claims
  - JWKS (JSON Web Key Set) support via key functions
  - Multiple issuer and audience support

# Supported Algorithms

The validator supports 14 signature algorithms:

HMAC:
  - HS256, HS384, HS512

RSA:
  - RS256, RS384, RS512 (RSASSA-PKCS1-v1_5)
  - PS256, PS384, PS512 (RSASSA-PSS)

ECDSA:
  - ES256, ES384, ES512
  - ES256K (secp256k1 curve)

EdDSA:
  - EdDSA (Ed25519)

# Basic Usage

	import (
	    "github.com/auth0/go-jwt-middleware/v3/validator"
	    "github.com/auth0/go-jwt-middleware/v3/jwks"
	)

	issuerURL, _ := url.Parse("https://auth.example.com/")

	// Create JWKS provider
	provider, err := jwks.NewCachingProvider(
	    jwks.WithIssuerURL(issuerURL),
	)
	if err != nil {
	    log.Fatal(err)
	}

	// Create validator
	v, err := validator.New(
	    validator.WithKeyFunc(provider.KeyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuer(issuerURL.String()),
	    validator.WithAudience("my-api"),
	)
	if err != nil {
	    log.Fatal(err)
	}

	// Validate token
	claims, err := v.ValidateToken(ctx, tokenString)
	if err != nil {
	    // Token invalid
	}

	// Type assert to ValidatedClaims
	validatedClaims := claims.(*validator.ValidatedClaims)

Note: The validator automatically checks exp (expiration time) and nbf (not before)
claims - you don't need to validate these yourself. This is secure by default.

	}

	func (c *MyCustomClaims) Validate(ctx context.Context) error {
	    if c.Scope == "" {
	        return errors.New("scope is required")
	    }
	    return nil
	}

	// Use with validator
	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	    validator.WithCustomClaims(func() *MyCustomClaims {
	        return &MyCustomClaims{}
	    }),
	)

	// Access custom claims
	claims, _ := v.ValidateToken(ctx, tokenString)
	validatedClaims := claims.(*validator.ValidatedClaims)
	customClaims := validatedClaims.CustomClaims.(*MyCustomClaims)
	fmt.Println(customClaims.Scope)

# Multiple Algorithms

For mixed-algorithm environments (e.g., MCD with RS256 + HS256 issuers),
use WithAlgorithms to allow multiple algorithms:

	v, err := validator.New(
	    validator.WithKeyFunc(provider.KeyFunc),
	    validator.WithAlgorithms([]validator.SignatureAlgorithm{
	        validator.RS256,
	        validator.HS256,
	    }),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	)

Algorithm enforcement: The validator extracts the alg header from incoming
tokens and rejects any token whose algorithm is not in the allowed list.
This check happens before JWKS fetch and signature verification (fail-fast),
preventing algorithm confusion attacks (e.g., an attacker sending an HS256
token when only RS256 is expected).

Note: When using WithAlgorithms with multiple algorithms, the key provider
must return jwk.Set (not raw keys). Use MultiIssuerProvider with
WithIssuerKeyConfig for symmetric issuers, or a CachingProvider for
asymmetric issuers.

# Multiple Issuers and Audiences

Support tokens from multiple issuers or for multiple audiences:

	// Static issuer list
	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuers([]string{
	        "https://auth1.example.com/",
	        "https://auth2.example.com/",
	    }),
	    validator.WithAudiences([]string{
	        "api1",
	        "api2",
	    }),
	)

	// Dynamic issuer resolution (custom domains of one Auth0 tenant)
	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuersResolver(func(ctx context.Context) ([]string, error) {
	        brand := ctx.Value("brand").(string)
	        return db.GetIssuersForBrand(ctx, brand)
	    }),
	    validator.WithAudience("my-api"),
	)

# Clock Skew Tolerance

Allow time-based claims to be off by a certain duration:

	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	    validator.WithAllowedClockSkew(30*time.Second),
	)

This is useful when server clocks are slightly out of sync.
Default: 0 (no clock skew allowed)

# Token Type Validation

By default the typ header of a token is not inspected. To enforce the JWT
access token profile of RFC 9068, where access tokens carry typ "at+jwt",
opt in with WithAllowedTypes:

	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	    validator.WithAllowedTypes([]string{"at+jwt"}),
	)

Tokens whose typ header is missing, empty, or not in the allowed list are
rejected with an invalid_token validation error. The check runs right after
the algorithm check, before the issuer is resolved or any key is fetched.
Matching is case-insensitive and an "application/" prefix is ignored, so
"at+jwt" and "application/at+jwt" are equivalent. Whitespace and media type
parameters are not stripped.

Auth0's default access tokens use typ "JWT", so this option requires an API
that uses the RFC 9068 Access Token Profile. One policy applies to all issuers,
and DPoP proof validation is not affected.

# Using HMAC Algorithms

For symmetric key algorithms (HS256, HS384, HS512):

	secretKey := []byte("your-256-bit-secret")

	keyFunc := func(ctx context.Context) (any, error) {
	    return secretKey, nil
	}

	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.HS256),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	)

# Using RSA Public Keys

For asymmetric algorithms (RS256, PS256, ES256, etc.):

	import (
	    "crypto/rsa"
	    "crypto/x509"
	    "encoding/pem"
	)

	publicKeyPEM := []byte(`-----BEGIN PUBLIC KEY-----...`)

	block, _ := pem.Decode(publicKeyPEM)
	pubKey, _ := x509.ParsePKIXPublicKey(block.Bytes)
	rsaPublicKey := pubKey.(*rsa.PublicKey)

	keyFunc := func(ctx context.Context) (any, error) {
	    return rsaPublicKey, nil
	}

	v, err := validator.New(
	    validator.WithKeyFunc(keyFunc),
	    validator.WithAlgorithm(validator.RS256),
	    validator.WithIssuer("https://issuer.example.com/"),
	    validator.WithAudience("my-api"),
	)

# Validated Claims Structure

The ValidatedClaims struct contains both registered and custom claims:

	type ValidatedClaims struct {
	    RegisteredClaims RegisteredClaims // Standard JWT claims
	    CustomClaims     CustomClaims     // Your custom claims
	}

	type RegisteredClaims struct {
	    Issuer          string   // iss
	    Subject         string   // sub
	    Audience        []string // aud
	    ID              string   // jti
	    Expiry          int64    // exp (Unix timestamp)
	    NotBefore       int64    // nbf (Unix timestamp)
	    IssuedAt        int64    // iat (Unix timestamp)
	    AuthorizedParty string   // azp
	    OrgID           string   // org_id
	    OrgName         string   // org_name
	    Act             *Actor   // act (RFC 8693 actor chain)
	}

# On-Behalf-Of / Token Exchange (RFC 8693)

Tokens issued via On-Behalf-Of Token Exchange carry an act (actor) claim that
identifies the party acting on behalf of the subject, plus azp and, for
organization-bound tokens, org_id/org_name. These are populated automatically
during validation; no extra configuration is required.

Per RFC 8693 §4.1, only the current actor (the outermost act.sub) may be used
for access-control decisions. The nested chain is informational and intended
for audit and logging only. Use the helpers on ValidatedClaims to stay on the
right side of this rule:

	claims, err := v.ValidateToken(ctx, tokenString)
	if err != nil {
	    // handle validation error
	}
	validated := claims.(*validator.ValidatedClaims)

	// The user the request is on behalf of.
	userID := validated.RegisteredClaims.Subject

	// The current actor: the client that performed the exchange.
	// Use ONLY this for authorization decisions.
	if actor := validated.CurrentActor(); actor != "" && !authorizedActors[actor] {
	    // reject: acting client is not permitted
	}

	// The full delegation chain, current-to-original, for audit logging only.
	// Never use nested actors for authorization. Per RFC 8693 §4.1 verification
	// does not fail on the actor claim, so a malformed chain (an actor with an
	// empty sub) is surfaced here as ErrMalformedDelegationChain rather than at
	// ValidateToken; the subjects gathered before the break are still returned.
	chain, err := validated.DelegationChain()
	if err != nil {
	    // audit: the chain was truncated at a malformed actor
	}

	// Organization context is preserved on org-bound tokens.
	orgID := validated.RegisteredClaims.OrgID

Delegation chains are limited to 5 levels by default; a token whose act claim
nests more actors than the limit is rejected with an invalid_claims validation
error. The limit is configurable via WithMaxActorChainDepth.

# Error Handling

	claims, err := v.ValidateToken(ctx, tokenString)
	if err != nil {
	    // Token validation failed
	    // Possible reasons:
	    // - Invalid signature
	    // - Token expired
	    // - Token not yet valid
	    // - Invalid issuer
	    // - Invalid audience
	    // - Token typ header not allowed (only when WithAllowedTypes is set)
	    // - Custom claims validation failed
	}

# Performance

The validator is optimized for performance:
  - Single-pass claim extraction
  - Minimal memory allocations
  - Direct JWT payload decoding for custom claims
  - Efficient string comparison for issuer/audience

Typical validation time:
  - With JWKS cache hit: <1ms
  - With JWKS cache miss: 50-200ms (network fetch)
  - HMAC validation: <0.1ms
  - RSA validation: <0.5ms

# Thread Safety

The Validator is immutable after creation and safe for concurrent use.
The same Validator instance can be used to validate multiple tokens
concurrently.

# Migration from go-jose v2

This package uses lestrrat-go/jwx v3 instead of square/go-jose v2.
Key differences:

1. Better performance and security
2. More comprehensive algorithm support
3. Improved JWKS handling with automatic kid matching
4. Native Go 1.18+ generics support
5. Active maintenance and updates

The API is designed to be familiar to go-jose users while leveraging
the improvements in jwx v3.
*/
package validator
