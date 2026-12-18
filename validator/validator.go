package validator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/core"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// contextKey is an unexported type for context keys to prevent collisions.
// Using an unexported type ensures that only this package can create context keys,
// eliminating the risk of collisions with other packages.
type contextKey int

const (
	// issuerContextKey is the context key for storing the issuer.
	issuerContextKey contextKey = iota
	keyIDContextKey
)

// IssuerFromContext extracts the issuer from the context.
// This is useful for JWKS providers that need to route requests based on the issuer.
//
// Note: The issuer is set from the unverified token claims before issuer validation,
// so that dynamic issuer resolvers have access to the iss claim. After ValidateToken
// returns successfully, the issuer in context is guaranteed to be validated.
//
// Returns the issuer string and true if found, or empty string and false if not present.
func IssuerFromContext(ctx context.Context) (string, bool) {
	issuer, ok := ctx.Value(issuerContextKey).(string)
	return issuer, ok
}

// KeyIDFromContext extracts the unverified kid header of the token being validated.
// It is set only after the issuer has been validated, so that a JWKS provider can
// refetch its key set when the kid is unknown.
func KeyIDFromContext(ctx context.Context) (string, bool) {
	keyID, ok := ctx.Value(keyIDContextKey).(string)
	return keyID, ok
}

// SetIssuerInContext stores the issuer in the context.
// This is primarily used for testing purposes. In production, the issuer is automatically
// set by ValidateToken before issuer validation, so that dynamic issuer resolvers
// (configured via WithIssuersResolver) have access to the unverified iss claim.
func SetIssuerInContext(ctx context.Context, issuer string) context.Context {
	return context.WithValue(ctx, issuerContextKey, issuer)
}

// SetKeyIDInContext stores the kid in the context.
// This is primarily used for testing purposes. In production, the kid is automatically
// set by ValidateToken after issuer validation.
func SetKeyIDInContext(ctx context.Context, keyID string) context.Context {
	return context.WithValue(ctx, keyIDContextKey, keyID)
}

// Signature algorithms
const (
	EdDSA  = SignatureAlgorithm("EdDSA")
	HS256  = SignatureAlgorithm("HS256")  // HMAC using SHA-256
	HS384  = SignatureAlgorithm("HS384")  // HMAC using SHA-384
	HS512  = SignatureAlgorithm("HS512")  // HMAC using SHA-512
	RS256  = SignatureAlgorithm("RS256")  // RSASSA-PKCS-v1.5 using SHA-256
	RS384  = SignatureAlgorithm("RS384")  // RSASSA-PKCS-v1.5 using SHA-384
	RS512  = SignatureAlgorithm("RS512")  // RSASSA-PKCS-v1.5 using SHA-512
	ES256  = SignatureAlgorithm("ES256")  // ECDSA using P-256 and SHA-256
	ES384  = SignatureAlgorithm("ES384")  // ECDSA using P-384 and SHA-384
	ES512  = SignatureAlgorithm("ES512")  // ECDSA using P-521 and SHA-512
	ES256K = SignatureAlgorithm("ES256K") // ECDSA using secp256k1 curve and SHA-256
	PS256  = SignatureAlgorithm("PS256")  // RSASSA-PSS using SHA256 and MGF1-SHA256
	PS384  = SignatureAlgorithm("PS384")  // RSASSA-PSS using SHA384 and MGF1-SHA384
	PS512  = SignatureAlgorithm("PS512")  // RSASSA-PSS using SHA512 and MGF1-SHA512
)

// Validator validates JWTs using the jwx v3 library.
type Validator struct {
	keyFunc                   func(context.Context) (any, error)          // Required.
	allowedAlgorithms         []SignatureAlgorithm                        // Required.
	expectedIssuers           []string                                    // Required (unless issuersResolver is set).
	expectedAudiences         []string                                    // Required.
	customClaims              func() CustomClaims                         // Optional.
	allowedClockSkew          time.Duration                               // Optional.
	issuersResolver           func(ctx context.Context) ([]string, error) // Optional: dynamic issuer resolution.
	registeredClaimsValidator func(claims RegisteredClaims) error         // Optional: custom registered claims validation.
	maxActorChainDepth        int                                         // Optional: max act delegation chain depth (default defaultMaxActorChainDepth).
	allowedTypes              []string                                    // Optional: when non-empty, enforce the typ header (normalized).
}

// SignatureAlgorithm is a signature algorithm.
type SignatureAlgorithm string

var allowedSigningAlgorithms = map[SignatureAlgorithm]bool{
	EdDSA:  true,
	HS256:  true,
	HS384:  true,
	HS512:  true,
	RS256:  true,
	RS384:  true,
	RS512:  true,
	ES256:  true,
	ES384:  true,
	ES512:  true,
	ES256K: true,
	PS256:  true,
	PS384:  true,
	PS512:  true,
}

// allowedDPoPAlgorithms contains only asymmetric algorithms per RFC 9449 Section 4.3.2.
// DPoP proofs MUST use asymmetric (public key) cryptographic algorithms.
// Symmetric algorithms (HS*) are explicitly excluded because using shared secrets
// would defeat the sender-constraining purpose of DPoP.
// ES256K (secp256k1 curve) is excluded as it's not standardized for DPoP in RFC 9449.
var allowedDPoPAlgorithms = map[SignatureAlgorithm]bool{
	EdDSA: true, // Edwards-curve Digital Signature Algorithm
	RS256: true, // RSASSA-PKCS1-v1_5 using SHA-256
	RS384: true, // RSASSA-PKCS1-v1_5 using SHA-384
	RS512: true, // RSASSA-PKCS1-v1_5 using SHA-512
	ES256: true, // ECDSA using P-256 and SHA-256
	ES384: true, // ECDSA using P-384 and SHA-384
	ES512: true, // ECDSA using P-521 and SHA-512
	PS256: true, // RSASSA-PSS using SHA-256 and MGF1-SHA256
	PS384: true, // RSASSA-PSS using SHA-384 and MGF1-SHA384
	PS512: true, // RSASSA-PSS using SHA-512 and MGF1-SHA512
}

// DPoPSupportedAlgorithms is a space-separated list of supported DPoP algorithms
// for use in WWW-Authenticate headers per RFC 9449 Section 7.1.
const DPoPSupportedAlgorithms = "ES256 ES384 ES512 RS256 RS384 RS512 PS256 PS384 PS512 EdDSA"

// New creates a new Validator with the provided options.
//
// Required options:
//   - WithKeyFunc: Function to provide verification key(s)
//   - WithAlgorithm: Signature algorithm to validate
//   - WithIssuer, WithIssuers, or WithIssuersResolver: Expected issuer claim(s) (iss)
//   - WithAudience or WithAudiences: Expected audience claim(s) (aud)
//
// Optional options:
//   - WithRegisteredClaimsValidator: Custom validation of registered claims (sub, exp, jti, etc.)
//   - WithCustomClaims: Custom claims validation
//   - WithAllowedClockSkew: Clock skew tolerance for time-based claims (default: 0)
//   - WithMaxActorChainDepth: Max act delegation chain depth for RFC 8693 tokens (default: 5)
//   - WithAllowedTypes: Enforce the JWT typ header, e.g. "at+jwt" for RFC 9068 (default: not checked)
//
// Example:
//
//	validator, err := validator.New(
//	    validator.WithKeyFunc(keyFunc),
//	    validator.WithAlgorithm(validator.RS256),
//	    validator.WithIssuer("https://issuer.example.com/"),
//	    validator.WithAudience("my-api"),
//	    validator.WithAllowedClockSkew(30*time.Second),
//	)
//	if err != nil {
//	    log.Fatal(err)
//	}
func New(opts ...Option) (*Validator, error) {
	v := &Validator{
		allowedClockSkew:   0,                         // Secure default: no clock skew
		maxActorChainDepth: defaultMaxActorChainDepth, // Default cap on act delegation chain depth.
	}

	// Apply all options
	for _, opt := range opts {
		if err := opt(v); err != nil {
			return nil, fmt.Errorf("invalid option: %w", err)
		}
	}

	// Validate required configuration
	if err := v.validate(); err != nil {
		return nil, fmt.Errorf("invalid validator configuration: %w", err)
	}

	return v, nil
}

// validate ensures all required fields are set.
func (v *Validator) validate() error {
	var errs []error

	if v.keyFunc == nil {
		errs = append(errs, errors.New("keyFunc is required (use WithKeyFunc)"))
	}
	if len(v.allowedAlgorithms) == 0 {
		errs = append(errs, errors.New("signature algorithm is required (use WithAlgorithm or WithAlgorithms)"))
	}
	// Either expectedIssuers or issuersResolver must be set (but not both)
	if len(v.expectedIssuers) == 0 && v.issuersResolver == nil {
		errs = append(errs, errors.New("issuer is required (use WithIssuer, WithIssuers, or WithIssuersResolver)"))
	}
	if len(v.expectedAudiences) == 0 {
		errs = append(errs, errors.New("audience is required (use WithAudience or WithAudiences)"))
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}

// ValidateToken validates the passed in JWT.
// This method is optimized for performance and abstracts the underlying JWT library.
//
// Security: The issuer is validated BEFORE fetching JWKS to prevent SSRF attacks.
// This ensures that the issuer claim is trusted before making external requests.
func (v *Validator) ValidateToken(ctx context.Context, tokenString string) (any, error) {
	// Step 1: Parse JWS envelope in a single pass (no signature verification).
	// This gives us both the algorithm header and unverified claims without
	// needing separate jwt.ParseInsecure + manual header decode.
	msg, err := jws.Parse([]byte(tokenString))
	if err != nil {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "failed to parse token", err)
	}

	// Step 1a: Validate token algorithm against allowed list (fail-fast).
	// Rejects tokens with disallowed algorithms before JWKS fetch or signature verification.
	sigs := msg.Signatures()
	if len(sigs) == 0 {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "token has no signatures", nil)
	}
	tokenAlg, ok := sigs[0].ProtectedHeaders().Algorithm()
	if !ok {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "token header missing required alg field", nil)
	}
	algStr := tokenAlg.String()
	algAllowed := false
	for _, allowed := range v.allowedAlgorithms {
		if string(allowed) == algStr {
			algAllowed = true
			break
		}
	}
	if !algAllowed {
		return nil, core.NewValidationError(core.ErrorCodeInvalidAlgorithm, fmt.Sprintf("token algorithm %q is not allowed (allowed: %v)", algStr, v.allowedAlgorithms), nil)
	}

	// Step 1a (continued): Enforce the typ header when configured (opt-in, RFC 9068).
	// Reads the protected header only, before any issuer resolution or JWKS fetch.
	if len(v.allowedTypes) > 0 {
		if err := v.validateType(sigs[0].ProtectedHeaders()); err != nil {
			return nil, core.NewValidationError(core.ErrorCodeInvalidToken, "access token typ header is not allowed", err)
		}
	}

	// Step 1b: Extract issuer from unverified payload.
	issuer, err := unverifiedIssuer(msg.Payload())
	if err != nil {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "failed to parse token claims", err)
	}
	if issuer == "" {
		return nil, core.NewValidationError(core.ErrorCodeInvalidIssuer, "token has no issuer claim", nil)
	}

	// Step 2: Pass unverified issuer into context so that the resolver
	// has access to the iss claim for dynamic issuer resolution.
	ctx = SetIssuerInContext(ctx, issuer)

	// Step 3: Validate issuer BEFORE fetching JWKS (security: prevents SSRF)
	if err := v.validateIssuerWithResolver(ctx, issuer); err != nil {
		return nil, core.NewValidationError(core.ErrorCodeInvalidIssuer, "issuer validation failed", err)
	}
	if keyID, ok := sigs[0].ProtectedHeaders().KeyID(); ok && keyID != "" {
		ctx = SetKeyIDInContext(ctx, keyID)
	}

	// Step 4: Get the verification key (now safe to fetch from validated issuer)
	key, err := v.keyFunc(ctx)
	if err != nil {
		return nil, core.NewValidationError(core.ErrorCodeJWKSFetchFailed, "error getting the keys from the key func", err)
	}

	// Step 5: Parse and validate token signature using the key
	token, err := v.parseToken(ctx, tokenString, key)
	if err != nil {
		return nil, err
	}

	// Step 6: Extract and validate remaining claims (optimized: single pass through token).
	// The issuer that was validated and used for key selection is passed in so the
	// verified token is bound to it.
	validatedClaims, err := v.extractAndValidateClaims(ctx, token, tokenString, issuer)
	if err != nil {
		return nil, err
	}

	return validatedClaims, nil
}

// parseToken parses and performs basic validation on the token.
// Abstraction point: This method wraps the underlying JWT library's parsing.
func (v *Validator) parseToken(_ context.Context, tokenString string, key any) (jwt.Token, error) {
	parseOpts := []jwt.ParseOption{
		jwt.WithAcceptableSkew(v.allowedClockSkew),
		jwt.WithValidate(true),
	}

	// Handle both single keys and JWK sets.
	// When using JWKS providers, key will be jwk.Set - use WithKeySet to automatically
	// select the correct key based on the token's kid header and embedded alg.
	// WithUseDefault(true) enables fallback: if the set has exactly one key and the
	// token has no kid header, that key is used. This is required for symmetric MCD
	// (HS256 keys typically don't use kid) and is safe because algorithm enforcement
	// already happened in ValidateToken before reaching this point.
	// WithInferAlgorithmFromKey(true) lets keys that omit the optional "alg" member
	// (RFC 7517 §4.4 makes it optional, and some providers/configurations do not emit it)
	// still be selected: jwx derives the algorithm from the key type and then matches it
	// against the token's alg header. This cannot widen the algorithm policy - the header was already checked
	// against v.allowedAlgorithms in ValidateToken, and inference only considers algorithms
	// compatible with the key type, so alg-confusion (e.g. an HS256 token against an RSA
	// key) is still rejected. Without this, alg-less keys contribute no verification
	// candidate and every token fails as an "unverifiable signature".
	// For single keys (byte slices, etc.), use WithKey with the configured algorithm.
	switch k := key.(type) {
	case jwk.Set:
		parseOpts = append(parseOpts, jwt.WithKeySet(k,
			jws.WithUseDefault(true),
			jws.WithInferAlgorithmFromKey(true),
		))
	default:
		if len(v.allowedAlgorithms) != 1 {
			return nil, fmt.Errorf(
				"multiple algorithms configured (%v) but key provider returned a raw key; "+
					"use a key provider that returns jwk.Set (e.g., MultiIssuerProvider with "+
					"WithIssuerKeyConfig), or use WithAlgorithm with a single algorithm for raw keys",
				v.allowedAlgorithms,
			)
		}
		jwxAlg, err := stringToJWXAlgorithm(string(v.allowedAlgorithms[0]))
		if err != nil {
			return nil, fmt.Errorf("unsupported algorithm: %w", err)
		}
		parseOpts = append(parseOpts, jwt.WithKey(jwxAlg, key))
	}

	token, err := jwt.ParseString(tokenString, parseOpts...)
	if err != nil {
		errStr := err.Error()
		switch {
		case strings.Contains(errStr, "signature verification failed"):
			return nil, core.NewValidationError(core.ErrorCodeInvalidSignature, "failed to parse and validate token", err)
		case strings.Contains(errStr, `"exp" not satisfied`):
			return nil, core.NewValidationError(core.ErrorCodeTokenExpired, "failed to parse and validate token", err)
		case strings.Contains(errStr, `"nbf" not satisfied`):
			return nil, core.NewValidationError(core.ErrorCodeTokenNotYetValid, "failed to parse and validate token", err)
		case strings.Contains(errStr, `"iat" not satisfied`):
			return nil, core.NewValidationError(core.ErrorCodeTokenNotYetValid, "failed to parse and validate token", err)
		case strings.Contains(errStr, "failed to find key with key ID"):
			return nil, core.NewValidationError(core.ErrorCodeJWKSKeyNotFound, "failed to parse and validate token", err)
		default:
			return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "failed to parse and validate token", err)
		}
	}

	return token, nil
}

// unverifiedIssuer reads the "iss" claim from an unverified JWT payload.
//
// The payload is decoded into a map so that only the exact "iss" member is read,
// matching how the JWT library reads the claim. A struct tag is not used because
// encoding/json matches struct tags case-insensitively.
//
// It returns an empty string when the claim is absent or null.
func unverifiedIssuer(payload []byte) (string, error) {
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", err
	}

	raw, ok := claims["iss"]
	if !ok {
		return "", nil
	}

	var issuer string
	if err := json.Unmarshal(raw, &issuer); err != nil {
		return "", err
	}
	return issuer, nil
}

// extractAndValidateClaims extracts claims from the token and validates them.
// Optimized to minimize method calls and allocations.
//
// selectedIssuer is the issuer that ValidateToken validated (before the JWKS
// fetch, for security) and used to select the verification keys. The verified
// token must carry exactly that issuer, so the issuer reported in
// RegisteredClaims is always the one whose keys verified the token.
func (v *Validator) extractAndValidateClaims(ctx context.Context, token jwt.Token, tokenString, selectedIssuer string) (*ValidatedClaims, error) {
	// Extract registered claims in a single pass
	issuer, _ := token.Issuer()
	if issuer != selectedIssuer {
		return nil, core.NewValidationError(core.ErrorCodeInvalidIssuer, "issuer validation failed",
			errors.New("verified token issuer does not match the issuer used for key selection"))
	}
	subject, _ := token.Subject()
	audience, _ := token.Audience()
	jwtID, _ := token.JwtID()
	expiration, _ := token.Expiration()
	notBefore, _ := token.NotBefore()
	issuedAt, _ := token.IssuedAt()

	// Validate audience (issuer already validated in ValidateToken before JWKS fetch)
	if err := v.validateAudience(audience); err != nil {
		return nil, core.NewValidationError(core.ErrorCodeInvalidAudience, "audience validation failed", err)
	}

	registeredClaims := RegisteredClaims{
		Issuer:    issuer,
		Subject:   subject,
		Audience:  audience,
		ID:        jwtID,
		Expiry:    timeToUnix(expiration),
		NotBefore: timeToUnix(notBefore),
		IssuedAt:  timeToUnix(issuedAt),
	}

	// Extract supplementary claims (cnf, act, azp, org_id, org_name) in a
	// single payload decode. These are not surfaced by the JWT library's typed
	// accessors, so they are read directly from the payload.
	supplementary, err := v.extractSupplementaryClaims(tokenString)
	if err != nil {
		return nil, err
	}

	// Populate On-Behalf-Of / Token Exchange (RFC 8693) and organization claims
	// before running the registered claims validator so that custom validators
	// can inspect the actor and organization context.
	registeredClaims.AuthorizedParty = supplementary.AuthorizedParty
	registeredClaims.OrgID = supplementary.OrgID
	registeredClaims.OrgName = supplementary.OrgName
	registeredClaims.Act = supplementary.Act

	// Run registered claims validator
	if v.registeredClaimsValidator != nil {
		if err := v.registeredClaimsValidator(registeredClaims); err != nil {
			return nil, core.NewValidationError(core.ErrorCodeInvalidClaims, "registered claims validation failed", err)
		}
	}

	// Handle custom claims if configured
	var customClaims CustomClaims
	if v.customClaimsExist() {
		var err error
		customClaims, err = v.extractCustomClaims(ctx, tokenString)
		if err != nil {
			return nil, err
		}
	}

	return &ValidatedClaims{
		RegisteredClaims:  registeredClaims,
		CustomClaims:      customClaims,
		ConfirmationClaim: supplementary.Cnf,
	}, nil
}

// defaultMaxActorChainDepth is the default maximum number of nested actors
// allowed in an act claim. Auth0 limits On-Behalf-Of delegation chains to 5
// levels (RFC 8693). The limit is configurable via WithMaxActorChainDepth; a
// token whose chain exceeds the configured depth is rejected with an
// invalid_claims validation error.
const defaultMaxActorChainDepth = 5

// extractCustomClaims extracts and validates custom claims from the token string.
// SDK-agnostic approach: Manually decodes JWT payload for maximum portability and performance.
// This allows swapping the underlying JWT library without changing this logic.
func (v *Validator) extractCustomClaims(ctx context.Context, tokenString string) (CustomClaims, error) {
	customClaims := v.customClaims()

	// JWT format: header.payload.signature
	// Extract and decode the payload (second part) directly
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, fmt.Sprintf("invalid JWT format: expected 3 parts, got %d", len(parts)), nil)
	}

	// Decode the payload using base64url encoding (JWT standard)
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "failed to decode JWT payload", err)
	}

	// Unmarshal JSON payload into custom claims struct
	if err := json.Unmarshal(payloadJSON, customClaims); err != nil {
		return nil, core.NewValidationError(core.ErrorCodeTokenMalformed, "failed to unmarshal custom claims", err)
	}

	// Validate the custom claims
	if err := customClaims.Validate(ctx); err != nil {
		return nil, core.NewValidationError(core.ErrorCodeInvalidClaims, "custom claims not validated", err)
	}

	return customClaims, nil
}

func (v *Validator) customClaimsExist() bool {
	return v.customClaims != nil && v.customClaims() != nil
}

// supplementaryClaims holds claims that are not exposed by the JWT library's
// typed accessors and are read directly from the token payload: the DPoP
// confirmation claim plus the On-Behalf-Of / Token Exchange (RFC 8693) and
// organization claims.
type supplementaryClaims struct {
	Cnf             *ConfirmationClaim
	Act             *Actor
	AuthorizedParty string
	OrgID           string
	OrgName         string
}

// extractSupplementaryClaims decodes the token payload once and extracts the
// cnf, act, azp, org_id, and org_name claims. All of these are optional and
// absent from ordinary Bearer tokens, so a token that lacks them yields a
// zero-valued result rather than an error.
//
// The token has already been signature-verified by the time this is called, so
// a malformed payload is not expected; decode/unmarshal failures are treated as
// "claims not present" to preserve the previous lenient behavior for the
// optional cnf claim. The act claim is decoded independently of the others so
// that a structurally broken act (for example, act sent as a string) is simply
// ignored and cannot suppress the security-relevant cnf claim. The one hard
// failure is an act claim whose delegation chain exceeds the configured depth
// (see WithMaxActorChainDepth), which is rejected with an invalid_claims
// validation error.
func (v *Validator) extractSupplementaryClaims(tokenString string) (supplementaryClaims, error) {
	var result supplementaryClaims

	// JWT format: header.payload.signature
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return result, nil
	}

	// Decode the payload using base64url encoding.
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return result, nil
	}

	// Decode each claim into its own raw message so that a malformed value in
	// one claim cannot take the others down with it. In particular, a broken
	// act must not drop the cnf claim, which would silently downgrade a
	// DPoP-bound token to a Bearer token.
	var payload struct {
		Cnf             json.RawMessage `json:"cnf,omitempty"`
		Act             json.RawMessage `json:"act,omitempty"`
		AuthorizedParty string          `json:"azp,omitempty"`
		OrgID           string          `json:"org_id,omitempty"`
		OrgName         string          `json:"org_name,omitempty"`
	}
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return result, nil
	}

	// cnf is decoded on its own; a malformed cnf is ignored, matching the
	// previous lenient behavior for the optional claim.
	if len(payload.Cnf) > 0 {
		var cnf ConfirmationClaim
		if err := json.Unmarshal(payload.Cnf, &cnf); err == nil {
			result.Cnf = &cnf
		}
	}

	// act is decoded independently. A structurally broken act is ignored
	// rather than surfaced as an error, per the RFC 8693 guidance that generic
	// verification should not fail on the actor claim.
	if len(payload.Act) > 0 {
		var act Actor
		if err := json.Unmarshal(payload.Act, &act); err == nil {
			// Enforce the RFC 8693 delegation chain depth limit. Depth counts
			// the number of nested actors; a chain deeper than the configured
			// limit is rejected as invalid.
			maxDepth := v.maxActorChainDepth
			if maxDepth <= 0 {
				maxDepth = defaultMaxActorChainDepth
			}
			if actorChainDepth(&act) > maxDepth {
				return result, core.NewValidationError(
					core.ErrorCodeInvalidClaims,
					fmt.Sprintf("act claim delegation chain exceeds maximum depth of %d", maxDepth),
					nil,
				)
			}
			result.Act = &act
		}
	}

	result.AuthorizedParty = payload.AuthorizedParty
	result.OrgID = payload.OrgID
	result.OrgName = payload.OrgName
	return result, nil
}

// actorChainDepth returns the number of actors in the delegation chain rooted
// at the given actor (0 when nil).
func actorChainDepth(a *Actor) int {
	depth := 0
	for ; a != nil; a = a.Act {
		depth++
	}
	return depth
}

// validateIssuer checks if the token issuer matches one of the expected issuers.
func (v *Validator) validateIssuer(issuer string) error {
	for _, expectedIssuer := range v.expectedIssuers {
		if issuer == expectedIssuer {
			return nil
		}
	}
	return core.NewValidationError(core.ErrorCodeInvalidIssuer, fmt.Sprintf("token issuer %q does not match any expected issuer", issuer), nil)
}

// validateIssuerWithResolver checks if the token issuer is valid using either
// the static expectedIssuers list or the dynamic issuersResolver function.
// This method should be called BEFORE fetching JWKS to prevent SSRF attacks.
func (v *Validator) validateIssuerWithResolver(ctx context.Context, issuer string) error {
	if issuer == "" {
		return core.NewValidationError(core.ErrorCodeInvalidIssuer, "token has no issuer", nil)
	}

	// Use dynamic resolver if configured
	if v.issuersResolver != nil {
		validIssuers, err := v.issuersResolver(ctx)
		if err != nil {
			return fmt.Errorf("failed to resolve issuers: %w", err)
		}

		// Check if issuer is in the resolved list
		for _, expected := range validIssuers {
			if issuer == expected {
				return nil
			}
		}
		return core.NewValidationError(core.ErrorCodeInvalidIssuer, fmt.Sprintf("issuer %q not allowed by resolver", issuer), nil)
	}

	// Fall back to static issuer validation
	return v.validateIssuer(issuer)
}

// mediaTypePrefix is the optional prefix of a media type used in the typ header.
// RFC 7515 Section 4.1.9 allows "application/" to be omitted.
const mediaTypePrefix = "application/"

// normalizeType lowercases a typ value and drops a leading "application/" when
// what follows is a single non-empty segment (RFC 7515 Section 4.1.9). It does
// not trim whitespace or strip media type parameters.
func normalizeType(typ string) string {
	typ = strings.ToLower(typ)
	if rest, ok := strings.CutPrefix(typ, mediaTypePrefix); ok && rest != "" && !strings.Contains(rest, "/") {
		return rest
	}
	return typ
}

// validateType checks the unverified protected typ header against the allowed
// types. A missing or empty typ is rejected. The returned error carries the raw
// token value and must never be copied into a client-facing message.
func (v *Validator) validateType(headers jws.Headers) error {
	raw, _ := headers.Type()
	if raw == "" {
		return errors.New("token has no typ header")
	}
	normalized := normalizeType(raw)
	for _, allowed := range v.allowedTypes {
		if normalized == allowed {
			return nil
		}
	}
	return fmt.Errorf("typ header %q not in allowed types %v", raw, v.allowedTypes)
}

// validateAudience checks if the token audiences contain at least one expected audience.
func (v *Validator) validateAudience(tokenAudiences []string) error {
	// Token must have at least one audience
	if len(tokenAudiences) == 0 {
		return core.NewValidationError(core.ErrorCodeInvalidAudience, "token has no audience", nil)
	}

	// Check if token contains at least one expected audience
	for _, tokenAud := range tokenAudiences {
		for _, expectedAud := range v.expectedAudiences {
			if tokenAud == expectedAud {
				return nil
			}
		}
	}

	return core.NewValidationError(core.ErrorCodeInvalidAudience, fmt.Sprintf("token audience %v does not match any expected audience %v", tokenAudiences, v.expectedAudiences), nil)
}

// stringToJWXAlgorithm converts our string algorithm to jwx's jwa.SignatureAlgorithm.
func stringToJWXAlgorithm(alg string) (jwa.SignatureAlgorithm, error) {
	switch SignatureAlgorithm(alg) {
	case HS256:
		return jwa.HS256(), nil
	case HS384:
		return jwa.HS384(), nil
	case HS512:
		return jwa.HS512(), nil
	case RS256:
		return jwa.RS256(), nil
	case RS384:
		return jwa.RS384(), nil
	case RS512:
		return jwa.RS512(), nil
	case ES256:
		return jwa.ES256(), nil
	case ES384:
		return jwa.ES384(), nil
	case ES512:
		return jwa.ES512(), nil
	case ES256K:
		return jwa.ES256K(), nil
	case PS256:
		return jwa.PS256(), nil
	case PS384:
		return jwa.PS384(), nil
	case PS512:
		return jwa.PS512(), nil
	case EdDSA:
		return jwa.EdDSA(), nil
	default:
		var zero jwa.SignatureAlgorithm
		return zero, fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

// timeToUnix converts a time.Time to Unix timestamp, returning 0 for zero time.
func timeToUnix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
}
