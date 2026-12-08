package validator

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/core"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type testClaims struct {
	Scope       string `json:"scope"`
	ReturnError error
}

func (tc *testClaims) Validate(context.Context) error {
	return tc.ReturnError
}

func TestValidator_ValidateToken(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
		subject  = "1234567890"
	)

	testCases := []struct {
		name              string
		token             string
		keyFunc           func(context.Context) (any, error)
		algorithm         SignatureAlgorithm
		customClaims      func() CustomClaims
		expectedError     error
		expectedErrorCode string
		expectedClaims    *ValidatedClaims
	}{
		{
			name:  "it successfully validates a token",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.-R2K2tZHDrgsEh9JNWcyk4aljtR6gZK0s2anNGlfwz0",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm: HS256,
			expectedClaims: &ValidatedClaims{
				RegisteredClaims: RegisteredClaims{
					Issuer:   issuer,
					Subject:  subject,
					Audience: []string{audience},
				},
			},
		},
		{
			name:  "it successfully validates a token with custom claims",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJzY29wZSI6InJlYWQ6bWVzc2FnZXMifQ.oqtUZQ-Q8un4CPduUBdGVq5gXpQVIFT_QSQjkOXFT5I",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm: HS256,
			customClaims: func() CustomClaims {
				return &testClaims{}
			},
			expectedClaims: &ValidatedClaims{
				RegisteredClaims: RegisteredClaims{
					Issuer:   issuer,
					Subject:  subject,
					Audience: []string{audience},
				},
				CustomClaims: &testClaims{
					Scope: "read:messages",
				},
			},
		},
		{
			name:  "it throws an error when token has a different signing algorithm than the validator",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.-R2K2tZHDrgsEh9JNWcyk4aljtR6gZK0s2anNGlfwz0",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         RS256,
			expectedError:     errors.New(`token algorithm "HS256" is not allowed (allowed: [RS256])`),
			expectedErrorCode: core.ErrorCodeInvalidAlgorithm,
		},
		{
			name:  "it throws an error when it cannot parse the token",
			token: "a.b",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New("failed to parse token: jws.Parse: failed to parse compact format: invalid compact serialization format: jws.Parse: jwsbb: invalid number of segments"),
			expectedErrorCode: core.ErrorCodeTokenMalformed,
		},
		{
			name:  "it throws an error when it fails to fetch the keys from the key func",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.-R2K2tZHDrgsEh9JNWcyk4aljtR6gZK0s2anNGlfwz0",
			keyFunc: func(context.Context) (any, error) {
				return nil, errors.New("key func error message")
			},
			algorithm:         HS256,
			expectedError:     errors.New("error getting the keys from the key func: key func error message"),
			expectedErrorCode: core.ErrorCodeJWKSFetchFailed,
		},
		{
			name:  "it throws an error when it fails to deserialize the claims because the signature is invalid",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.vR2K2tZHDrgsEh9zNWcyk4aljtR6gZK0s2anNGlfwz0",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New("failed to parse and validate token: jwt.ParseString: failed to parse string: jwt.VerifyCompact: signature verification failed for HS256: invalid HMAC signature"),
			expectedErrorCode: core.ErrorCodeInvalidSignature,
		},
		{
			name:  "it throws an error when it fails to validate the registered claims",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIn0.VoIwDVmb--26wGrv93NmjNZYa4nrzjLw4JANgEjPI28",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New("audience validation failed: token has no audience"),
			expectedErrorCode: core.ErrorCodeInvalidAudience,
		},
		{
			name:  "it throws an error when it fails to validate the custom claims",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJzY29wZSI6InJlYWQ6bWVzc2FnZXMifQ.oqtUZQ-Q8un4CPduUBdGVq5gXpQVIFT_QSQjkOXFT5I",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm: HS256,
			customClaims: func() CustomClaims {
				return &testClaims{
					ReturnError: errors.New("custom claims error message"),
				}
			},
			expectedError: errors.New("custom claims not validated: custom claims error message"),
		},
		{
			name:  "it successfully validates a token even if customClaims() returns nil",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJzY29wZSI6InJlYWQ6bWVzc2FnZXMifQ.oqtUZQ-Q8un4CPduUBdGVq5gXpQVIFT_QSQjkOXFT5I",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm: HS256,
			customClaims: func() CustomClaims {
				return nil
			},
			expectedClaims: &ValidatedClaims{
				RegisteredClaims: RegisteredClaims{
					Issuer:   issuer,
					Subject:  subject,
					Audience: []string{audience},
				},
				CustomClaims: nil,
			},
		},
		{
			name:  "it successfully validates a token with exp, nbf and iat",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJpYXQiOjE2NjY5Mzc2ODYsIm5iZiI6MTY2NjkzOTAwMCwiZXhwIjo5NjY3OTM3Njg2fQ.FKZogkm08gTfYfPU6eYu7OHCjJKnKGLiC0IfoIOPEhs",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm: HS256,
			expectedClaims: &ValidatedClaims{
				RegisteredClaims: RegisteredClaims{
					Issuer:    issuer,
					Subject:   subject,
					Audience:  []string{audience},
					Expiry:    9667937686,
					NotBefore: 1666939000,
					IssuedAt:  1666937686,
				},
			},
		},
		{
			name:  "it throws an error when token is not valid yet",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJpYXQiOjE2NjY5Mzc2ODYsIm5iZiI6OTY2NjkzOTAwMCwiZXhwIjoxNjY3OTM3Njg2fQ.yUizJ-zK_33tv1qBVvDKO0RuCWtvJ02UQKs8gBadgGY",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New(`failed to parse and validate token: jwt.ParseString: failed to parse string: jwt.Validate: validation failed: "exp" not satisfied: token is expired`),
			expectedErrorCode: core.ErrorCodeTokenExpired,
		},
		{
			name:  "it throws an error when token is expired",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJpYXQiOjE2NjY5Mzc2ODYsIm5iZiI6MTY2NjkzOTAwMCwiZXhwIjo2Njc5Mzc2ODZ9.SKvz82VOXRi_sjvZWIsPG9vSWAXKKgVS4DkGZcwFKL8",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New(`failed to parse and validate token: jwt.ParseString: failed to parse string: jwt.Validate: validation failed: "exp" not satisfied: token is expired`),
			expectedErrorCode: core.ErrorCodeTokenExpired,
		},
		{
			name:  "it throws an error when token is issued in the future",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJpYXQiOjkxNjY2OTM3Njg2LCJuYmYiOjE2NjY5MzkwMDAsImV4cCI6ODY2NzkzNzY4Nn0.ieFV7XNJxiJyw8ARq9yHw-01Oi02e3P2skZO10ypxL8",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New(`failed to parse and validate token: jwt.ParseString: failed to parse string: jwt.Validate: validation failed: "iat" not satisfied`),
			expectedErrorCode: core.ErrorCodeTokenNotYetValid,
		},
		{
			name:  "it throws an error when token issuer is invalid",
			token: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2hhY2tlZC1qd3QtbWlkZGxld2FyZS5ldS5hdXRoMC5jb20vIiwic3ViIjoiMTIzNDU2Nzg5MCIsImF1ZCI6WyJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLWFwaS8iXSwiaWF0Ijo5MTY2NjkzNzY4NiwibmJmIjoxNjY2OTM5MDAwLCJleHAiOjg2Njc5Mzc2ODZ9.b5gXNrUNfd_jyCWZF-6IPK_UFfvTr9wBQk9_QgRQ8rA",
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			algorithm:         HS256,
			expectedError:     errors.New(`issuer validation failed: token issuer "https://hacked-jwt-middleware.eu.auth0.com/" does not match any expected issuer`),
			expectedErrorCode: core.ErrorCodeInvalidIssuer,
		},
	}

	for _, testCase := range testCases {
		testCase := testCase
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			opts := []Option{
				WithKeyFunc(testCase.keyFunc),
				WithAlgorithm(testCase.algorithm),
				WithIssuer(issuer),
				WithAudiences([]string{audience, "another-audience"}),
				WithAllowedClockSkew(time.Second),
			}
			if testCase.customClaims != nil {
				opts = append(opts, WithCustomClaims(testCase.customClaims))
			}

			validator, err := New(opts...)
			require.NoError(t, err)

			tokenClaims, err := validator.ValidateToken(context.Background(), testCase.token)
			if testCase.expectedError != nil {
				assert.EqualError(t, err, testCase.expectedError.Error())
				assert.Nil(t, tokenClaims)
				if testCase.expectedErrorCode != "" {
					var validationErr *core.ValidationError
					assert.True(t, errors.As(err, &validationErr), "error should be a *core.ValidationError")
					assert.Equal(t, testCase.expectedErrorCode, validationErr.Code)
					assert.True(t, errors.Is(err, core.ErrJWTInvalid), "error should match core.ErrJWTInvalid")
				}
			} else {
				require.NoError(t, err)
				assert.Exactly(t, testCase.expectedClaims, tokenClaims)
			}
		})
	}
}

func TestNewValidator(t *testing.T) {
	const (
		issuer    = "https://go-jwt-middleware.eu.auth0.com/"
		audience  = "https://go-jwt-middleware-api/"
		algorithm = HS256
	)

	var keyFunc = func(context.Context) (any, error) {
		return []byte("secret"), nil
	}

	t.Run("successful creation with all required options", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
	})

	t.Run("successful creation with WithAudiences", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudiences([]string{audience, "another-audience"}),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
	})

	t.Run("successful creation with optional parameters", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
			WithAllowedClockSkew(30*time.Second),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
		assert.Equal(t, 30*time.Second, v.allowedClockSkew)
	})

	t.Run("it throws an error when the keyFunc is nil", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(nil),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "keyFunc cannot be nil")
	})

	t.Run("it throws an error when keyFunc is missing", func(t *testing.T) {
		_, err := New(
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "keyFunc is required")
	})

	t.Run("it throws an error when the signature algorithm is empty", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(""),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported signature algorithm")
	})

	t.Run("it throws an error when the signature algorithm is unsupported", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm("none"),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported signature algorithm")
	})

	t.Run("it throws an error when algorithm is missing", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "signature algorithm is required")
	})

	t.Run("it throws an error when the issuerURL is empty", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(""),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "issuer cannot be empty")
	})

	t.Run("it throws an error when the issuerURL is invalid", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer("ht!tp://invalid url with spaces"),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid issuer URL")
	})

	t.Run("it throws an error when issuer is missing", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "issuer is required")
	})

	t.Run("it throws an error when the audience is empty", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(""),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "audience cannot be empty")
	})

	t.Run("it throws an error when audiences list is empty", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudiences([]string{}),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "audiences cannot be empty")
	})

	t.Run("it throws an error when audience is missing", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "audience is required")
	})

	t.Run("it throws an error when audiences contains empty string", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudiences([]string{"valid-aud", ""}),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "audience at index 1 cannot be empty")
	})

	t.Run("it throws an error when clock skew is negative", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
			WithAllowedClockSkew(-1*time.Second),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "clock skew cannot be negative")
	})

	t.Run("it throws an error when custom claims function is nil", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuer(issuer),
			WithAudience(audience),
			WithCustomClaims[*testClaims](nil), // Need to specify type for nil
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "custom claims function cannot be nil")
	})

	t.Run("WithIssuers accepts multiple issuers", func(t *testing.T) {
		issuers := []string{
			"https://issuer1.example.com/",
			"https://issuer2.example.com/",
			"https://issuer3.example.com/",
		}
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuers(issuers),
			WithAudience(audience),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
		assert.Equal(t, issuers, v.expectedIssuers)
	})

	t.Run("WithIssuers rejects empty list", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuers([]string{}),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "issuers cannot be empty")
	})

	t.Run("WithIssuers rejects list with empty string", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuers([]string{"https://valid.com/", ""}),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "issuer at index 1 cannot be empty")
	})

	t.Run("WithIssuers rejects list with invalid URL", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(algorithm),
			WithIssuers([]string{"https://valid.com/", "ht!tp://invalid url"}),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid issuer URL at index 1")
	})
}

func TestAllSignatureAlgorithms(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)

	keyFunc := func(context.Context) (any, error) {
		return []byte("secret"), nil
	}

	algorithms := []SignatureAlgorithm{
		EdDSA,
		HS256, HS384, HS512,
		RS256, RS384, RS512,
		ES256, ES384, ES512, ES256K,
		PS256, PS384, PS512,
	}

	for _, alg := range algorithms {
		alg := alg
		t.Run(string(alg), func(t *testing.T) {
			v, err := New(
				WithKeyFunc(keyFunc),
				WithAlgorithm(alg),
				WithIssuer(issuer),
				WithAudience(audience),
			)
			require.NoError(t, err)
			require.NotNil(t, v)
			assert.Equal(t, []SignatureAlgorithm{alg}, v.allowedAlgorithms)
		})
	}
}

func TestStringToJWXAlgorithm(t *testing.T) {
	testCases := []struct {
		name          string
		algorithm     string
		expectError   bool
		errorContains string
	}{
		// Test all supported algorithms
		{name: "HS256", algorithm: "HS256", expectError: false},
		{name: "HS384", algorithm: "HS384", expectError: false},
		{name: "HS512", algorithm: "HS512", expectError: false},
		{name: "RS256", algorithm: "RS256", expectError: false},
		{name: "RS384", algorithm: "RS384", expectError: false},
		{name: "RS512", algorithm: "RS512", expectError: false},
		{name: "ES256", algorithm: "ES256", expectError: false},
		{name: "ES384", algorithm: "ES384", expectError: false},
		{name: "ES512", algorithm: "ES512", expectError: false},
		{name: "ES256K", algorithm: "ES256K", expectError: false},
		{name: "PS256", algorithm: "PS256", expectError: false},
		{name: "PS384", algorithm: "PS384", expectError: false},
		{name: "PS512", algorithm: "PS512", expectError: false},
		{name: "EdDSA", algorithm: "EdDSA", expectError: false},
		// Test unsupported algorithm
		{name: "unsupported", algorithm: "INVALID", expectError: true, errorContains: "unsupported algorithm: INVALID"},
		{name: "none", algorithm: "none", expectError: true, errorContains: "unsupported algorithm: none"},
	}

	for _, tc := range testCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			jwxAlg, err := stringToJWXAlgorithm(tc.algorithm)

			if tc.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.errorContains)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, jwxAlg)
				assert.Equal(t, tc.algorithm, jwxAlg.String())
			}
		})
	}
}

func TestValidateIssuer(t *testing.T) {
	v := &Validator{
		expectedIssuers: []string{
			"https://issuer1.example.com/",
			"https://issuer2.example.com/",
		},
	}

	t.Run("valid issuer matches first", func(t *testing.T) {
		err := v.validateIssuer("https://issuer1.example.com/")
		assert.NoError(t, err)
	})

	t.Run("valid issuer matches second", func(t *testing.T) {
		err := v.validateIssuer("https://issuer2.example.com/")
		assert.NoError(t, err)
	})

	t.Run("invalid issuer does not match any", func(t *testing.T) {
		err := v.validateIssuer("https://hacker.example.com/")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), `token issuer "https://hacker.example.com/" does not match any expected issuer`)
	})
}

func TestValidateAudience(t *testing.T) {
	v := &Validator{
		expectedAudiences: []string{
			"audience1",
			"audience2",
		},
	}

	t.Run("valid when token has matching audience", func(t *testing.T) {
		err := v.validateAudience([]string{"audience1"})
		assert.NoError(t, err)
	})

	t.Run("valid when token has multiple audiences with one matching", func(t *testing.T) {
		err := v.validateAudience([]string{"other", "audience2", "another"})
		assert.NoError(t, err)
	})

	t.Run("error when token has no audiences", func(t *testing.T) {
		err := v.validateAudience([]string{})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token has no audience")
	})

	t.Run("error when token audiences do not match any expected", func(t *testing.T) {
		err := v.validateAudience([]string{"wrong-audience", "another-wrong"})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token audience")
		assert.Contains(t, err.Error(), "does not match any expected audience")
	})
}

func TestExtractCustomClaims(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)

	keyFunc := func(context.Context) (any, error) {
		return []byte("secret"), nil
	}

	t.Run("error when token has invalid base64 in payload", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithCustomClaims(func() *testClaims {
				return &testClaims{}
			}),
		)
		require.NoError(t, err)

		// Create a token with invalid base64 in the payload
		// Format: header.invalid-base64-payload.signature
		invalidToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.!!!invalid-base64!!!.signature"

		_, err = v.extractCustomClaims(context.Background(), invalidToken)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to decode JWT payload")
	})

	t.Run("error when token payload is not valid JSON", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithCustomClaims(func() *testClaims {
				return &testClaims{}
			}),
		)
		require.NoError(t, err)

		// Create a token with valid base64 but invalid JSON
		// "not-json" in base64url: bm90LWpzb24
		invalidToken := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.bm90LWpzb24.signature"

		_, err = v.extractCustomClaims(context.Background(), invalidToken)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to unmarshal custom claims")
	})

	t.Run("error when token format is invalid (not 3 parts)", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithCustomClaims(func() *testClaims {
				return &testClaims{}
			}),
		)
		require.NoError(t, err)

		// Create a token with only 2 parts
		invalidToken := "header.payload"

		_, err = v.extractCustomClaims(context.Background(), invalidToken)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid JWT format")
		assert.Contains(t, err.Error(), "expected 3 parts, got 2")
	})

	t.Run("error when token format has too many parts", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithCustomClaims(func() *testClaims {
				return &testClaims{}
			}),
		)
		require.NoError(t, err)

		// Create a token with 4 parts
		invalidToken := "header.payload.signature.extra"

		_, err = v.extractCustomClaims(context.Background(), invalidToken)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "invalid JWT format")
		assert.Contains(t, err.Error(), "expected 3 parts, got 4")
	})
}

func TestValidator_IssuerValidationInValidateToken(t *testing.T) {
	const (
		tokenIssuer = "https://go-jwt-middleware.eu.auth0.com/"
		audience    = "https://go-jwt-middleware-api/"
	)

	t.Run("it throws an error when token issuer does not match any expected issuer", func(t *testing.T) {
		// Use a valid token with issuer "https://go-jwt-middleware.eu.auth0.com/"
		// but configure validator to expect a different issuer
		token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.-R2K2tZHDrgsEh9JNWcyk4aljtR6gZK0s2anNGlfwz0"

		// Configure validator to expect a different issuer
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) {
				return []byte("secret"), nil
			}),
			WithAlgorithm(HS256),
			WithIssuer("https://different-issuer.example.com/"),
			WithAudience(audience),
		)
		require.NoError(t, err)

		_, err = v.ValidateToken(context.Background(), token)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "issuer validation failed")
		assert.Contains(t, err.Error(), "does not match any expected issuer")
	})
}

func TestParseToken_DefensiveAlgorithmCheck(t *testing.T) {
	// This test covers defensive code in parseToken that checks for unsupported algorithms.
	// While WithAlgorithm validates algorithms at construction time, parseToken has
	// defensive checks in case the Validator struct is modified directly.
	t.Run("error when algorithm is unsupported in parseToken", func(t *testing.T) {
		// Create a validator with an invalid algorithm by bypassing normal construction
		// This tests the defensive code path in parseToken
		v := &Validator{
			allowedAlgorithms: []SignatureAlgorithm{"UNSUPPORTED"},
			keyFunc: func(context.Context) (any, error) {
				return []byte("secret"), nil
			},
			expectedIssuers:   []string{"https://issuer.example.com/"},
			expectedAudiences: []string{"audience"},
		}

		token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdfQ.-R2K2tZHDrgsEh9JNWcyk4aljtR6gZK0s2anNGlfwz0"
		key := []byte("secret")

		_, err := v.parseToken(context.Background(), token, key)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported algorithm")
	})
}

func TestParseToken_WithJWKSet(t *testing.T) {
	// This test ensures the jwk.Set code path in parseToken is taken.
	// The http-jwks-example test provides end-to-end validation of JWKS functionality.
	// This unit test verifies parseToken correctly handles jwk.Set type.
	t.Run("handles jwk.Set type correctly", func(t *testing.T) {
		// Create an empty jwk.Set to test the type switch
		set := jwk.NewSet()

		// Create a simple validator
		v := &Validator{
			allowedAlgorithms: []SignatureAlgorithm{HS256},
			expectedIssuers:   []string{"https://issuer.example.com/"},
			expectedAudiences: []string{"audience"},
		}

		// Call parseToken directly to test the jwk.Set branch
		// Expected: type switch detects jwk.Set and uses jwt.WithKeySet
		// This will fail validation (no valid keys), but that's ok - we're testing the code path
		token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbS8iLCJhdWQiOlsiYXVkaWVuY2UiXX0.4Adcj0pYJ0iqh_iFcxJDCbU9wE9c0q4mKIwZH4u1rLo"

		_, err := v.parseToken(context.Background(), token, set)

		// Expected to fail with signature verification error (not algorithm error)
		// This confirms the jwk.Set code path was taken
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse and validate token")
		// Should NOT contain "unsupported algorithm" since we're using HS256
		assert.NotContains(t, err.Error(), "unsupported algorithm")
	})
}

// MCD (Multiple Custom Domains) Tests

func TestIssuerFromContext(t *testing.T) {
	t.Run("returns issuer when present in context", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), issuerContextKey, "https://auth.brand-a.example.com/")

		issuer, ok := IssuerFromContext(ctx)

		assert.True(t, ok)
		assert.Equal(t, "https://auth.brand-a.example.com/", issuer)
	})

	t.Run("returns false when issuer not in context", func(t *testing.T) {
		ctx := context.Background()

		issuer, ok := IssuerFromContext(ctx)

		assert.False(t, ok)
		assert.Empty(t, issuer)
	})

	t.Run("returns false when wrong type in context", func(t *testing.T) {
		ctx := context.WithValue(context.Background(), issuerContextKey, 123)

		issuer, ok := IssuerFromContext(ctx)

		assert.False(t, ok)
		assert.Empty(t, issuer)
	})
}

func TestSetIssuerInContext(t *testing.T) {
	t.Run("successfully sets issuer in context", func(t *testing.T) {
		ctx := context.Background()
		issuer := "https://example.auth0.com/"

		ctx = SetIssuerInContext(ctx, issuer)

		retrievedIssuer, ok := IssuerFromContext(ctx)
		assert.True(t, ok)
		assert.Equal(t, issuer, retrievedIssuer)
	})
}

func TestWithIssuersResolver(t *testing.T) {
	t.Run("successfully sets issuer resolver", func(t *testing.T) {
		resolver := func(ctx context.Context) ([]string, error) {
			return []string{"https://auth.brand-a.example.com/"}, nil
		}

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(resolver),
			WithAudience("audience"),
		)

		require.NoError(t, err)
		assert.NotNil(t, v)
		assert.NotNil(t, v.issuersResolver)
		assert.Empty(t, v.expectedIssuers)
	})

	t.Run("returns error when resolver is nil", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(nil),
			WithAudience("audience"),
		)

		assert.Error(t, err)
		assert.Nil(t, v)
		assert.Contains(t, err.Error(), "resolver cannot be nil")
	})

	t.Run("returns error when used with WithIssuer", func(t *testing.T) {
		resolver := func(ctx context.Context) ([]string, error) {
			return []string{"https://auth.brand-a.example.com/"}, nil
		}

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuer("https://auth.brand-a.example.com/"),
			WithIssuersResolver(resolver),
			WithAudience("audience"),
		)

		assert.Error(t, err)
		assert.Nil(t, v)
		assert.Contains(t, err.Error(), "cannot use WithIssuersResolver with WithIssuer/WithIssuers")
	})

	t.Run("returns error when used with WithIssuers", func(t *testing.T) {
		resolver := func(ctx context.Context) ([]string, error) {
			return []string{"https://auth.brand-a.example.com/"}, nil
		}

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuers([]string{"https://auth.brand-a.example.com/"}),
			WithIssuersResolver(resolver),
			WithAudience("audience"),
		)

		assert.Error(t, err)
		assert.Nil(t, v)
		assert.Contains(t, err.Error(), "cannot use WithIssuersResolver with WithIssuer/WithIssuers")
	})
}

func TestWithIssuer_MutualExclusivity(t *testing.T) {
	t.Run("returns error when used after WithIssuersResolver", func(t *testing.T) {
		resolver := func(ctx context.Context) ([]string, error) {
			return []string{"https://auth.brand-a.example.com/"}, nil
		}

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(resolver),
			WithIssuer("https://auth.brand-a.example.com/"),
			WithAudience("audience"),
		)

		assert.Error(t, err)
		assert.Nil(t, v)
		assert.Contains(t, err.Error(), "cannot use WithIssuer with WithIssuersResolver")
	})
}

func TestWithIssuers_MutualExclusivity(t *testing.T) {
	t.Run("returns error when used after WithIssuersResolver", func(t *testing.T) {
		resolver := func(ctx context.Context) ([]string, error) {
			return []string{"https://auth.brand-a.example.com/"}, nil
		}

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(resolver),
			WithIssuers([]string{"https://auth.brand-a.example.com/"}),
			WithAudience("audience"),
		)

		assert.Error(t, err)
		assert.Nil(t, v)
		assert.Contains(t, err.Error(), "cannot use WithIssuers with WithIssuersResolver")
	})
}

func TestValidateIssuerWithResolver(t *testing.T) {
	t.Run("validates issuer using static list", func(t *testing.T) {
		v := &Validator{
			expectedIssuers: []string{
				"https://auth.brand-a.example.com/",
				"https://auth.brand-b.example.com/",
			},
		}

		err := v.validateIssuerWithResolver(context.Background(), "https://auth.brand-a.example.com/")
		assert.NoError(t, err)

		err = v.validateIssuerWithResolver(context.Background(), "https://auth.brand-b.example.com/")
		assert.NoError(t, err)

		err = v.validateIssuerWithResolver(context.Background(), "https://unknown.auth0.com/")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token issuer")
	})

	t.Run("validates issuer using resolver", func(t *testing.T) {
		v := &Validator{
			issuersResolver: func(ctx context.Context) ([]string, error) {
				return []string{
					"https://auth.brand-a.example.com/",
					"https://auth.brand-b.example.com/",
				}, nil
			},
		}

		err := v.validateIssuerWithResolver(context.Background(), "https://auth.brand-a.example.com/")
		assert.NoError(t, err)

		err = v.validateIssuerWithResolver(context.Background(), "https://unknown.auth0.com/")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "not allowed by resolver")
	})

	t.Run("returns error when resolver fails", func(t *testing.T) {
		v := &Validator{
			issuersResolver: func(ctx context.Context) ([]string, error) {
				return nil, errors.New("database connection failed")
			},
		}

		err := v.validateIssuerWithResolver(context.Background(), "https://auth.brand-a.example.com/")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to resolve issuers")
		assert.Contains(t, err.Error(), "database connection failed")
	})

	t.Run("returns error when issuer is empty", func(t *testing.T) {
		v := &Validator{
			expectedIssuers: []string{"https://auth.brand-a.example.com/"},
		}

		err := v.validateIssuerWithResolver(context.Background(), "")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token has no issuer")
	})
}

func TestValidateToken_WithIssuersResolver(t *testing.T) {
	const (
		brandAIssuer = "https://auth.brand-a.example.com/"
		brandBIssuer = "https://auth.brand-b.example.com/"
		audience     = "https://api.example.com/"
	)

	// Generate token dynamically with brandA issuer
	brandAToken := generateTestToken(t, brandAIssuer, audience, []byte("secret"))

	t.Run("successfully validates token with dynamic resolver", func(t *testing.T) {
		// Track that issuer was added to context
		var receivedIssuer string
		keyFunc := func(ctx context.Context) (any, error) {
			issuer, ok := IssuerFromContext(ctx)
			if ok {
				receivedIssuer = issuer
			}
			return []byte("secret"), nil
		}

		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuersResolver(func(ctx context.Context) ([]string, error) {
				return []string{brandAIssuer, brandBIssuer}, nil
			}),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), brandAToken)

		assert.NoError(t, err)
		assert.NotNil(t, claims)
		assert.Equal(t, brandAIssuer, receivedIssuer, "issuer should be passed to keyFunc via context")

		validatedClaims := claims.(*ValidatedClaims)
		assert.Equal(t, brandAIssuer, validatedClaims.RegisteredClaims.Issuer)
	})

	t.Run("rejects token when resolver does not allow issuer", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(func(ctx context.Context) ([]string, error) {
				// Only allow brandB, not brandA
				return []string{brandBIssuer}, nil
			}),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), brandAToken)

		assert.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "issuer validation failed")
		assert.Contains(t, err.Error(), "not allowed by resolver")
	})

	t.Run("rejects token when resolver returns error", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(func(ctx context.Context) ([]string, error) {
				return nil, errors.New("database unavailable")
			}),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), brandAToken)

		assert.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "issuer validation failed")
		assert.Contains(t, err.Error(), "failed to resolve issuers")
		assert.Contains(t, err.Error(), "database unavailable")
	})

	t.Run("rejects token without issuer claim", func(t *testing.T) {
		// Generate token without issuer claim
		tokenNoIssuer := generateTestTokenWithoutIssuer(t, audience, []byte("secret"))

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuersResolver(func(ctx context.Context) ([]string, error) {
				return []string{brandAIssuer}, nil
			}),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), tokenNoIssuer)

		assert.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "token has no issuer claim")
	})
}

// generateTestToken creates a test JWT token with the given issuer, audience, and signing key.
// The token expires in 1 hour to prevent expiration issues during tests.
func generateTestToken(t *testing.T, issuer, audience string, secret []byte) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Issuer(issuer).
		Audience([]string{audience}).
		Subject("1234567890").
		Expiration(time.Now().Add(1 * time.Hour)).
		Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret))
	require.NoError(t, err)

	return string(signed)
}

func TestWithAlgorithms(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)
	keyFunc := func(context.Context) (any, error) {
		return []byte("secret"), nil
	}

	t.Run("accepts multiple algorithms", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithms([]SignatureAlgorithm{RS256, HS256}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
		assert.Equal(t, []SignatureAlgorithm{RS256, HS256}, v.allowedAlgorithms)
	})

	t.Run("rejects empty algorithms list", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithms([]SignatureAlgorithm{}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "algorithms list cannot be empty")
	})

	t.Run("rejects unsupported algorithm in list", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithms([]SignatureAlgorithm{RS256, "INVALID"}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported signature algorithm at index 1")
	})

	t.Run("validates token with allowed algorithm using jwk.Set", func(t *testing.T) {
		secret := []byte("super-secret-key-that-is-long-enough")

		// Build a jwk.Set with the HS256 key and kid (simulates what MultiIssuerProvider does)
		jwkKey, err := jwk.Import(secret)
		require.NoError(t, err)
		require.NoError(t, jwkKey.Set(jwk.AlgorithmKey, jwa.HS256()))
		require.NoError(t, jwkKey.Set(jwk.KeyIDKey, "test-kid"))
		set := jwk.NewSet()
		require.NoError(t, set.AddKey(jwkKey))

		token := generateTestTokenWithKid(t, issuer, audience, secret, "test-kid")

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) {
				return set, nil
			}),
			WithAlgorithms([]SignatureAlgorithm{HS256, RS256}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), token)
		assert.NoError(t, err)
		assert.NotNil(t, claims)
	})

	t.Run("rejects token with disallowed algorithm", func(t *testing.T) {
		// Token is signed with HS256 but validator only allows RS256+ES256
		token := generateTestToken(t, issuer, audience, []byte("secret"))

		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithms([]SignatureAlgorithm{RS256, ES256}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), token)
		assert.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), `token algorithm "HS256" is not allowed`)
	})

	t.Run("rejects WithAlgorithm after WithAlgorithms", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithms([]SignatureAlgorithm{RS256, HS256}),
			WithAlgorithm(RS256),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "cannot use WithAlgorithm with WithAlgorithms")
	})

	t.Run("rejects WithAlgorithms after WithAlgorithm", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(RS256),
			WithAlgorithms([]SignatureAlgorithm{RS256, HS256}),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "cannot use WithAlgorithms with WithAlgorithm")
	})
}

func TestValidateToken_EdgeCases(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)

	t.Run("rejects token with no alg in header", func(t *testing.T) {
		// Craft a JWS with an empty alg ("none"-like) by building raw JWS.
		// A header with {"typ":"JWT"} but no alg field.
		// base64url({"typ":"JWT"}) = eyJ0eXAiOiJKV1QifQ
		// base64url({"iss":"https://go-jwt-middleware.eu.auth0.com/","aud":["https://go-jwt-middleware-api/"]}) = eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJhdWQiOlsiaHR0cHM6Ly9nby1qd3QtbWlkZGxld2FyZS1hcGkvIl19
		// This won't parse as valid JWS (jws.Parse requires alg), so this tests the parse error path.
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		// Token with header {"typ":"JWT"} and no alg - hits the missing alg check
		_, err = v.ValidateToken(context.Background(), "eyJ0eXAiOiJKV1QifQ.eyJpc3MiOiJ0ZXN0In0.fake")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token header missing required alg field")
	})

	t.Run("rejects token with corrupt payload JSON", func(t *testing.T) {
		// Create a valid JWS structure with HS256 alg but corrupt payload
		// Header: {"alg":"HS256","typ":"JWT"} → eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
		// Payload: not-json (base64url of "not json") → bm90IGpzb24
		// Signature: fake
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		_, err = v.ValidateToken(context.Background(), "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.bm90IGpzb24.fake")
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "failed to parse token claims")
	})

	t.Run("rejects token with empty issuer claim", func(t *testing.T) {
		// Token with iss="" (empty string issuer)
		secret := []byte("super-secret-key-that-is-long-enough")
		token, err := jwt.NewBuilder().
			Audience([]string{audience}).
			Subject("user").
			Expiration(time.Now().Add(time.Hour)).
			Build()
		require.NoError(t, err)

		signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret))
		require.NoError(t, err)

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return secret, nil }),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		_, err = v.ValidateToken(context.Background(), string(signed))
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "token has no issuer claim")
	})
}

func TestParseToken_MultiAlgRawKeyError(t *testing.T) {
	t.Run("returns error when multiple algorithms with raw key", func(t *testing.T) {
		v := &Validator{
			allowedAlgorithms: []SignatureAlgorithm{RS256, HS256},
			expectedIssuers:   []string{"https://issuer.example.com/"},
			expectedAudiences: []string{"audience"},
		}

		token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLmNvbS8iLCJhdWQiOlsiYXVkaWVuY2UiXX0.4Adcj0pYJ0iqh_iFcxJDCbU9wE9c0q4mKIwZH4u1rLo"
		key := []byte("secret") // raw key, not jwk.Set

		_, err := v.parseToken(context.Background(), token, key)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "multiple algorithms configured")
		assert.Contains(t, err.Error(), "key provider returned a raw key")
	})
}

// generateTestTokenWithoutIssuer creates a test JWT token without an issuer claim.
// Used for testing issuer validation failures.
func generateTestTokenWithoutIssuer(t *testing.T, audience string, secret []byte) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Audience([]string{audience}).
		Subject("1234567890").
		Expiration(time.Now().Add(1 * time.Hour)).
		Build()
	require.NoError(t, err)

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret))
	require.NoError(t, err)

	return string(signed)
}

// generateTestTokenWithKid creates a test JWT token with a specific kid in the header.
// Used for testing jwk.Set key matching with multi-algorithm configurations.
func generateTestTokenWithKid(t *testing.T, issuer, audience string, secret []byte, kid string) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Issuer(issuer).
		Audience([]string{audience}).
		Subject("1234567890").
		Expiration(time.Now().Add(1 * time.Hour)).
		Build()
	require.NoError(t, err)

	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)

	return string(signed)
}

func TestWithRegisteredClaimsValidator(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)

	keyFunc := func(context.Context) (any, error) {
		return []byte("secret"), nil
	}

	t.Run("successfully creates validator with registered claims validator", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(func(claims RegisteredClaims) error {
				return nil
			}),
		)
		assert.NoError(t, err)
		assert.NotNil(t, v)
		assert.NotNil(t, v.registeredClaimsValidator)
	})

	t.Run("returns error when validator function is nil", func(t *testing.T) {
		_, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(nil),
		)
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "registered claims validator function cannot be nil")
	})
}

func TestValidateToken_WithRegisteredClaimsValidator(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)

	secret := []byte("secret")
	keyFunc := func(context.Context) (any, error) {
		return secret, nil
	}

	t.Run("passes when registered claims validator succeeds", func(t *testing.T) {
		token := generateTestToken(t, issuer, audience, secret)

		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(func(claims RegisteredClaims) error {
				if claims.Subject == "" {
					return errors.New("subject is required")
				}
				return nil
			}),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), token)
		assert.NoError(t, err)
		assert.NotNil(t, claims)

		validated := claims.(*ValidatedClaims)
		assert.Equal(t, "1234567890", validated.RegisteredClaims.Subject)
	})

	t.Run("fails when registered claims validator rejects token", func(t *testing.T) {
		token := generateTestToken(t, issuer, audience, secret)

		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(func(claims RegisteredClaims) error {
				if claims.ID == "" {
					return errors.New("jti is required")
				}
				return nil
			}),
		)
		require.NoError(t, err)

		// generateTestToken does not include jti
		claims, err := v.ValidateToken(context.Background(), token)
		assert.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "registered claims validation failed")
		assert.Contains(t, err.Error(), "jti is required")

		var validationErr *core.ValidationError
		assert.True(t, errors.As(err, &validationErr))
		assert.Equal(t, core.ErrorCodeInvalidClaims, validationErr.Code)
	})

	t.Run("validator receives correct claims values", func(t *testing.T) {
		token := generateTestToken(t, issuer, audience, secret)

		var receivedClaims RegisteredClaims
		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(func(claims RegisteredClaims) error {
				receivedClaims = claims
				return nil
			}),
		)
		require.NoError(t, err)

		_, err = v.ValidateToken(context.Background(), token)
		require.NoError(t, err)

		assert.Equal(t, issuer, receivedClaims.Issuer)
		assert.Equal(t, "1234567890", receivedClaims.Subject)
		assert.Equal(t, []string{audience}, receivedClaims.Audience)
		assert.NotZero(t, receivedClaims.Expiry)
	})

	t.Run("works alongside custom claims", func(t *testing.T) {
		// Token with scope claim
		token := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2dvLWp3dC1taWRkbGV3YXJlLmV1LmF1dGgwLmNvbS8iLCJzdWIiOiIxMjM0NTY3ODkwIiwiYXVkIjpbImh0dHBzOi8vZ28tand0LW1pZGRsZXdhcmUtYXBpLyJdLCJzY29wZSI6InJlYWQ6bWVzc2FnZXMifQ.oqtUZQ-Q8un4CPduUBdGVq5gXpQVIFT_QSQjkOXFT5I"

		v, err := New(
			WithKeyFunc(keyFunc),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
			WithRegisteredClaimsValidator(func(claims RegisteredClaims) error {
				if claims.Subject == "" {
					return errors.New("subject is required")
				}
				return nil
			}),
			WithCustomClaims(func() *testClaims {
				return &testClaims{}
			}),
		)
		require.NoError(t, err)

		claims, err := v.ValidateToken(context.Background(), token)
		assert.NoError(t, err)
		assert.NotNil(t, claims)

		validated := claims.(*ValidatedClaims)
		assert.Equal(t, "1234567890", validated.RegisteredClaims.Subject)
		assert.Equal(t, "read:messages", validated.CustomClaims.(*testClaims).Scope)
	})
}

// makeUnsignedToken builds a header.payload.signature string from the given
// payload. Supplementary-claims extraction reads the payload directly without
// verifying the signature, so a fake signature is sufficient here.
func makeUnsignedToken(t *testing.T, payload map[string]any) string {
	t.Helper()

	payloadJSON, err := json.Marshal(payload)
	require.NoError(t, err)

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signature := base64.RawURLEncoding.EncodeToString([]byte("fake-signature"))

	return header + "." + payloadB64 + "." + signature
}

func TestValidator_extractSupplementaryClaims(t *testing.T) {
	v := &Validator{}

	t.Run("bearer token leaves all OBO fields empty", func(t *testing.T) {
		token := makeUnsignedToken(t, map[string]any{
			"iss": "https://issuer.example.com",
			"sub": "user123",
			"aud": "https://api.example.com",
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		assert.Nil(t, got.Act)
		assert.Empty(t, got.AuthorizedParty)
		assert.Empty(t, got.OrgID)
		assert.Empty(t, got.OrgName)
		assert.Nil(t, got.Cnf)
	})

	t.Run("single exchange token", func(t *testing.T) {
		token := makeUnsignedToken(t, map[string]any{
			"sub": "auth0|user123",
			"aud": "https://calendar-api.acme.com",
			"azp": "mcp_server_client_id",
			"act": map[string]any{
				"sub": "mcp_server_client_id",
				"act": map[string]any{"sub": "spa_client_id"},
			},
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		assert.Equal(t, "mcp_server_client_id", got.AuthorizedParty)
		require.NotNil(t, got.Act)
		assert.Equal(t, "mcp_server_client_id", got.Act.Subject)
		require.NotNil(t, got.Act.Act)
		assert.Equal(t, "spa_client_id", got.Act.Act.Subject)
	})

	t.Run("cnf claim is extracted", func(t *testing.T) {
		token := makeUnsignedToken(t, map[string]any{
			"sub": "user123",
			"aud": "https://api.example.com",
			"cnf": map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		require.NotNil(t, got.Cnf)
		assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", got.Cnf.JKT)
	})

	t.Run("organization claims", func(t *testing.T) {
		token := makeUnsignedToken(t, map[string]any{
			"sub":      "auth0|user123",
			"aud":      "https://api.example.com",
			"org_id":   "org_abc123",
			"org_name": "acme",
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		assert.Equal(t, "org_abc123", got.OrgID)
		assert.Equal(t, "acme", got.OrgName)
	})

	t.Run("chain at the maximum depth is accepted", func(t *testing.T) {
		// 5 nested actors is the limit and must be allowed.
		token := makeUnsignedToken(t, map[string]any{
			"sub": "auth0|user123",
			"aud": "https://api.example.com",
			"act": map[string]any{
				"sub": "a1",
				"act": map[string]any{
					"sub": "a2",
					"act": map[string]any{
						"sub": "a3",
						"act": map[string]any{
							"sub": "a4",
							"act": map[string]any{"sub": "a5"},
						},
					},
				},
			},
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		require.NotNil(t, got.Act)
		assert.Equal(t, 5, actorChainDepth(got.Act))
	})

	t.Run("chain exceeding the maximum depth is rejected", func(t *testing.T) {
		// 6 nested actors exceeds the RFC 8693 delegation limit.
		token := makeUnsignedToken(t, map[string]any{
			"sub": "auth0|user123",
			"aud": "https://api.example.com",
			"act": map[string]any{
				"sub": "a1",
				"act": map[string]any{
					"sub": "a2",
					"act": map[string]any{
						"sub": "a3",
						"act": map[string]any{
							"sub": "a4",
							"act": map[string]any{
								"sub": "a5",
								"act": map[string]any{"sub": "a6"},
							},
						},
					},
				},
			},
		})

		got, err := v.extractSupplementaryClaims(token)
		require.Error(t, err)
		assert.Nil(t, got.Act)

		var validationErr *core.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, core.ErrorCodeInvalidClaims, validationErr.Code)
	})

	t.Run("malformed token is treated as no supplementary claims", func(t *testing.T) {
		got, err := v.extractSupplementaryClaims("not-a-jwt")
		require.NoError(t, err)
		assert.Nil(t, got.Act)
		assert.Nil(t, got.Cnf)
	})

	t.Run("malformed act is ignored and does not drop cnf", func(t *testing.T) {
		// act sent as a string rather than an object. This must not suppress
		// the cnf claim, which would silently downgrade a DPoP-bound token to
		// a Bearer token.
		token := makeUnsignedToken(t, map[string]any{
			"sub": "auth0|user123",
			"aud": "https://api.example.com",
			"act": "not-an-object",
			"cnf": map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
		})

		got, err := v.extractSupplementaryClaims(token)
		require.NoError(t, err)
		assert.Nil(t, got.Act)
		require.NotNil(t, got.Cnf)
		assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", got.Cnf.JKT)
	})

	t.Run("configured depth overrides the default", func(t *testing.T) {
		// A validator configured to allow only 2 levels rejects a 3-level chain.
		shallow := &Validator{maxActorChainDepth: 2}
		token := makeUnsignedToken(t, map[string]any{
			"sub": "auth0|user123",
			"aud": "https://api.example.com",
			"act": map[string]any{
				"sub": "a1",
				"act": map[string]any{
					"sub": "a2",
					"act": map[string]any{"sub": "a3"},
				},
			},
		})

		got, err := shallow.extractSupplementaryClaims(token)
		require.Error(t, err)
		assert.Nil(t, got.Act)

		var validationErr *core.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, core.ErrorCodeInvalidClaims, validationErr.Code)
	})
}

func TestActorChainDepth(t *testing.T) {
	assert.Equal(t, 0, actorChainDepth(nil))
	assert.Equal(t, 1, actorChainDepth(&Actor{Subject: "a"}))
	assert.Equal(t, 2, actorChainDepth(&Actor{Subject: "a", Act: &Actor{Subject: "b"}}))
}

// signTokenHS256 signs the given payload with HS256 using the shared secret so
// the resulting token verifies through the public ValidateToken path.
func signTokenHS256(t *testing.T, secret []byte, payload map[string]any) string {
	t.Helper()

	token := jwt.New()
	for k, val := range payload {
		require.NoError(t, token.Set(k, val))
	}

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), secret))
	require.NoError(t, err)

	return string(signed)
}

// TestValidateToken_OnBehalfOfClaims exercises the RFC 8693 On-Behalf-Of claims
// end to end through the public ValidateToken entry point, rather than through
// extractSupplementaryClaims directly.
func TestValidateToken_OnBehalfOfClaims(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
	)
	secret := []byte("secret")

	newValidator := func(t *testing.T, opts ...Option) *Validator {
		t.Helper()
		base := []Option{
			WithKeyFunc(func(context.Context) (any, error) { return secret, nil }),
			WithAlgorithm(HS256),
			WithIssuer(issuer),
			WithAudience(audience),
		}
		v, err := New(append(base, opts...)...)
		require.NoError(t, err)
		return v
	}

	t.Run("actor, org, and azp land on the returned claims", func(t *testing.T) {
		token := signTokenHS256(t, secret, map[string]any{
			"iss":      issuer,
			"sub":      "auth0|user123",
			"aud":      audience,
			"azp":      "mcp_server_client_id",
			"org_id":   "org_abc123",
			"org_name": "acme",
			"act": map[string]any{
				"sub": "mcp_server_client_id",
				"act": map[string]any{"sub": "spa_client_id"},
			},
		})

		claims, err := newValidator(t).ValidateToken(context.Background(), token)
		require.NoError(t, err)

		validated, ok := claims.(*ValidatedClaims)
		require.True(t, ok)
		assert.Equal(t, "mcp_server_client_id", validated.RegisteredClaims.AuthorizedParty)
		assert.Equal(t, "org_abc123", validated.RegisteredClaims.OrgID)
		assert.Equal(t, "acme", validated.RegisteredClaims.OrgName)
		assert.True(t, validated.HasActor())
		assert.Equal(t, "mcp_server_client_id", validated.CurrentActor())

		chain, err := validated.DelegationChain()
		require.NoError(t, err)
		assert.Equal(t, []string{"mcp_server_client_id", "spa_client_id"}, chain)
	})

	t.Run("over-depth chain surfaces an invalid_claims error", func(t *testing.T) {
		token := signTokenHS256(t, secret, map[string]any{
			"iss": issuer,
			"sub": "auth0|user123",
			"aud": audience,
			"act": map[string]any{
				"sub": "a1",
				"act": map[string]any{
					"sub": "a2",
					"act": map[string]any{
						"sub": "a3",
						"act": map[string]any{
							"sub": "a4",
							"act": map[string]any{
								"sub": "a5",
								"act": map[string]any{"sub": "a6"},
							},
						},
					},
				},
			},
		})

		claims, err := newValidator(t).ValidateToken(context.Background(), token)
		require.Error(t, err)
		assert.Nil(t, claims)

		var validationErr *core.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, core.ErrorCodeInvalidClaims, validationErr.Code)
	})

	t.Run("empty-sub actor does not fail verification but surfaces on the chain", func(t *testing.T) {
		// Per RFC 8693 §4.1 generic verification does not fail on the actor
		// claim, so a token whose act chain contains an empty sub still
		// validates. The malformed chain is surfaced only when the caller walks
		// it via DelegationChain.
		token := signTokenHS256(t, secret, map[string]any{
			"iss": issuer,
			"sub": "auth0|user123",
			"aud": audience,
			"act": map[string]any{
				"sub": "mcp_server_client_id",
				"act": map[string]any{
					"sub": "",
					"act": map[string]any{"sub": "spa_client_id"},
				},
			},
		})

		claims, err := newValidator(t).ValidateToken(context.Background(), token)
		require.NoError(t, err)

		validated, ok := claims.(*ValidatedClaims)
		require.True(t, ok)
		assert.True(t, validated.HasActor())
		assert.Equal(t, "mcp_server_client_id", validated.CurrentActor())

		chain, err := validated.DelegationChain()
		require.ErrorIs(t, err, ErrMalformedDelegationChain)
		assert.Equal(t, []string{"mcp_server_client_id"}, chain)
	})

	t.Run("malformed act does not drop cnf", func(t *testing.T) {
		// A DPoP-bound token whose act is malformed must keep its cnf claim so
		// the DPoP binding is not silently lost.
		token := signTokenHS256(t, secret, map[string]any{
			"iss": issuer,
			"sub": "auth0|user123",
			"aud": audience,
			"act": "not-an-object",
			"cnf": map[string]any{"jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"},
		})

		claims, err := newValidator(t).ValidateToken(context.Background(), token)
		require.NoError(t, err)

		validated, ok := claims.(*ValidatedClaims)
		require.True(t, ok)
		assert.False(t, validated.HasActor())
		assert.True(t, validated.HasConfirmation())
		assert.Equal(t, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I", validated.GetConfirmationJKT())
	})

	t.Run("configured depth is enforced end to end", func(t *testing.T) {
		token := signTokenHS256(t, secret, map[string]any{
			"iss": issuer,
			"sub": "auth0|user123",
			"aud": audience,
			"act": map[string]any{
				"sub": "a1",
				"act": map[string]any{
					"sub": "a2",
					"act": map[string]any{"sub": "a3"},
				},
			},
		})

		claims, err := newValidator(t, WithMaxActorChainDepth(2)).ValidateToken(context.Background(), token)
		require.Error(t, err)
		assert.Nil(t, claims)

		var validationErr *core.ValidationError
		require.ErrorAs(t, err, &validationErr)
		assert.Equal(t, core.ErrorCodeInvalidClaims, validationErr.Code)
	})
}

// TestWithMaxActorChainDepth covers option validation.
func TestWithMaxActorChainDepth(t *testing.T) {
	t.Run("positive value is accepted", func(t *testing.T) {
		v := &Validator{}
		require.NoError(t, WithMaxActorChainDepth(3)(v))
		assert.Equal(t, 3, v.maxActorChainDepth)
	})

	t.Run("zero is rejected", func(t *testing.T) {
		v := &Validator{}
		require.Error(t, WithMaxActorChainDepth(0)(v))
	})

	t.Run("negative is rejected", func(t *testing.T) {
		v := &Validator{}
		require.Error(t, WithMaxActorChainDepth(-1)(v))
	})

	t.Run("New applies the default when the option is not used", func(t *testing.T) {
		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return []byte("secret"), nil }),
			WithAlgorithm(HS256),
			WithIssuer("https://issuer.example.com/"),
			WithAudience("https://api.example.com/"),
		)
		require.NoError(t, err)
		assert.Equal(t, defaultMaxActorChainDepth, v.maxActorChainDepth)
	})
}

// TestValidator_JWKSWithoutAlg is a regression test for the case where a JWKS
// key omits the optional "alg" member (RFC 7517 §4.4 makes it optional). Before
// jws.WithInferAlgorithmFromKey was wired into parseToken, alg-less keys
// contributed no verification candidate and every RS256 token verified against
// such a key set failed with an unverifiable-signature error.
func TestValidator_JWKSWithoutAlg(t *testing.T) {
	const (
		issuer   = "https://go-jwt-middleware.eu.auth0.com/"
		audience = "https://go-jwt-middleware-api/"
		kid      = "test-rsa-kid"
	)

	rsaPrivate, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// buildSet returns a jwk.Set holding the RSA public key with the given kid.
	// When withAlg is false the key omits the "alg" member, mirroring Auth0.
	buildSet := func(t *testing.T, withAlg bool) jwk.Set {
		t.Helper()

		pubKey, err := jwk.Import(rsaPrivate.Public())
		require.NoError(t, err)
		require.NoError(t, pubKey.Set(jwk.KeyIDKey, kid))
		require.NoError(t, pubKey.Set(jwk.KeyUsageKey, "sig"))
		if withAlg {
			require.NoError(t, pubKey.Set(jwk.AlgorithmKey, jwa.RS256()))
		}

		set := jwk.NewSet()
		require.NoError(t, set.AddKey(pubKey))

		return set
	}

	// signRS256 produces a valid RS256 token carrying the matching kid header.
	signRS256 := func(t *testing.T) string {
		t.Helper()

		token, err := jwt.NewBuilder().
			Issuer(issuer).
			Audience([]string{audience}).
			Subject("1234567890").
			Expiration(time.Now().Add(1 * time.Hour)).
			Build()
		require.NoError(t, err)

		signKey, err := jwk.Import(rsaPrivate)
		require.NoError(t, err)
		require.NoError(t, signKey.Set(jwk.KeyIDKey, kid))

		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, kid))

		signed, err := jwt.Sign(token, jwt.WithKey(jwa.RS256(), signKey, jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)

		return string(signed)
	}

	newValidator := func(t *testing.T, set jwk.Set) *Validator {
		t.Helper()

		v, err := New(
			WithKeyFunc(func(context.Context) (any, error) { return set, nil }),
			WithAlgorithm(RS256),
			WithIssuer(issuer),
			WithAudience(audience),
		)
		require.NoError(t, err)

		return v
	}

	t.Run("validates RS256 token when JWKS key omits alg", func(t *testing.T) {
		v := newValidator(t, buildSet(t, false))

		claims, err := v.ValidateToken(context.Background(), signRS256(t))
		require.NoError(t, err)
		assert.NotNil(t, claims)
	})

	t.Run("still validates RS256 token when JWKS key includes alg", func(t *testing.T) {
		v := newValidator(t, buildSet(t, true))

		claims, err := v.ValidateToken(context.Background(), signRS256(t))
		require.NoError(t, err)
		assert.NotNil(t, claims)
	})

	t.Run("rejects HS256 token forged against the alg-less RSA key", func(t *testing.T) {
		// Classic algorithm-confusion payload: an HS256 token keyed on the RSA
		// public key bytes. The header-alg allowlist rejects it before key
		// selection, so inference never gets the chance to misuse the RSA key.
		token, err := jwt.NewBuilder().
			Issuer(issuer).
			Audience([]string{audience}).
			Subject("1234567890").
			Expiration(time.Now().Add(1 * time.Hour)).
			Build()
		require.NoError(t, err)

		headers := jws.NewHeaders()
		require.NoError(t, headers.Set(jws.KeyIDKey, kid))
		forged, err := jwt.Sign(token, jwt.WithKey(jwa.HS256(), rsaPrivate.PublicKey.N.Bytes(), jws.WithProtectedHeaders(headers)))
		require.NoError(t, err)

		v := newValidator(t, buildSet(t, false))

		_, err = v.ValidateToken(context.Background(), string(forged))
		require.Error(t, err)
	})
}

// signRawHS256 signs a raw JSON payload with HS256. Unlike signTokenHS256, it
// keeps the payload bytes exactly as given, so tests can control member names,
// member order and duplicate members.
func signRawHS256(t *testing.T, secret []byte, payload string) string {
	t.Helper()

	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	body := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, secret)
	_, err := mac.Write([]byte(header + "." + body))
	require.NoError(t, err)

	return header + "." + body + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// TestValidateToken_IssuerClaimConfusion covers tokens whose payload carries
// members that differ from "iss" only by case or Unicode case folding. A token
// signed by one trusted issuer must never be reported as issued by another one.
func TestValidateToken_IssuerClaimConfusion(t *testing.T) {
	const (
		issuerA  = "https://a.example.com/"
		issuerB  = "https://b.example.com/"
		audience = "https://api.example.com/"
	)
	secrets := map[string][]byte{
		issuerA: []byte("issuer-a-secret-0123456789abcdef"),
		issuerB: []byte("issuer-b-secret-0123456789abcdef"),
	}

	// The key func mimics jwks.MultiIssuerProvider: it returns the key of the
	// issuer found in the context, and only that key.
	v, err := New(
		WithKeyFunc(func(ctx context.Context) (any, error) {
			issuer, ok := IssuerFromContext(ctx)
			if !ok {
				return nil, errors.New("issuer not found in context")
			}
			secret, ok := secrets[issuer]
			if !ok {
				return nil, fmt.Errorf("no key for issuer %q", issuer)
			}
			return secret, nil
		}),
		WithAlgorithm(HS256),
		WithIssuers([]string{issuerA, issuerB}),
		WithAudience(audience),
	)
	require.NoError(t, err)

	exp := time.Now().Add(time.Hour).Unix()
	claimsJSON := func(members string) string {
		return fmt.Sprintf(`{%s,"sub":"admin","aud":%q,"exp":%d}`, members, audience, exp)
	}

	t.Run("rejects tokens signed by one issuer that claim another issuer", func(t *testing.T) {
		// Every payload is signed with issuer A's secret only, and tries to be
		// accepted while reporting issuer B.
		variants := []string{"ISS", "Iss", "iSs", "isS", "iſs", "ıss"}
		for _, variant := range variants {
			for _, members := range []string{
				fmt.Sprintf(`"iss":%q,%q:%q`, issuerB, variant, issuerA),
				fmt.Sprintf(`%q:%q,"iss":%q`, variant, issuerA, issuerB),
			} {
				t.Run(members, func(t *testing.T) {
					token := signRawHS256(t, secrets[issuerA], claimsJSON(members))

					claims, err := v.ValidateToken(context.Background(), token)

					require.Error(t, err)
					assert.Nil(t, claims)
					var validationErr *core.ValidationError
					require.ErrorAs(t, err, &validationErr)
					assert.Equal(t, core.ErrorCodeInvalidSignature, validationErr.Code,
						"the token must be verified with issuer B's key, which it was not signed with")
				})
			}
		}
	})

	t.Run("does not treat a case variant of iss as the issuer", func(t *testing.T) {
		for _, variant := range []string{"ISS", "Iss", "iſs"} {
			t.Run(variant, func(t *testing.T) {
				token := signRawHS256(t, secrets[issuerA], claimsJSON(fmt.Sprintf(`%q:%q`, variant, issuerA)))

				claims, err := v.ValidateToken(context.Background(), token)

				require.Error(t, err)
				assert.Nil(t, claims)
				assert.Contains(t, err.Error(), "token has no issuer claim")
			})
		}
	})

	t.Run("accepts a legitimate token that also carries a case variant of iss", func(t *testing.T) {
		for _, variant := range []string{"ISS", "iſs"} {
			t.Run(variant, func(t *testing.T) {
				token := signRawHS256(t, secrets[issuerA], claimsJSON(fmt.Sprintf(`"iss":%q,%q:%q`, issuerA, variant, issuerB)))

				claims, err := v.ValidateToken(context.Background(), token)

				require.NoError(t, err)
				validatedClaims := claims.(*ValidatedClaims)
				assert.Equal(t, issuerA, validatedClaims.RegisteredClaims.Issuer)
			})
		}
	})

	t.Run("rejects a non-string issuer", func(t *testing.T) {
		token := signRawHS256(t, secrets[issuerA], claimsJSON(`"iss":123`))

		claims, err := v.ValidateToken(context.Background(), token)

		require.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "failed to parse token claims")
	})

	t.Run("rejects a null issuer", func(t *testing.T) {
		token := signRawHS256(t, secrets[issuerA], claimsJSON(`"iss":null`))

		claims, err := v.ValidateToken(context.Background(), token)

		require.Error(t, err)
		assert.Nil(t, claims)
		assert.Contains(t, err.Error(), "token has no issuer claim")
	})
}

func TestUnverifiedIssuer(t *testing.T) {
	testCases := []struct {
		name    string
		payload string
		want    string
		wantErr bool
	}{
		{name: "exact iss", payload: `{"iss":"https://a.example.com/"}`, want: "https://a.example.com/"},
		{name: "escaped exact iss", payload: `{"\u0069ss":"https://a.example.com/"}`, want: "https://a.example.com/"},
		{name: "null after exact iss", payload: `{"iss":"https://a.example.com/","iss":null}`, want: ""},
		{name: "absent iss", payload: `{"sub":"user"}`, want: ""},
		{name: "null iss", payload: `{"iss":null}`, want: ""},
		{name: "null payload", payload: `null`, want: ""},
		{name: "uppercase variant only", payload: `{"ISS":"https://a.example.com/"}`, want: ""},
		{name: "case-folded variant only", payload: `{"iſs":"https://a.example.com/"}`, want: ""},
		{name: "variant after exact iss", payload: `{"iss":"https://b.example.com/","ISS":"https://a.example.com/"}`, want: "https://b.example.com/"},
		{name: "case-folded variant after exact iss", payload: `{"iss":"https://b.example.com/","iſs":"https://a.example.com/"}`, want: "https://b.example.com/"},
		{name: "duplicate exact iss uses the last value, like the JWT library", payload: `{"iss":"https://a.example.com/","iss":"https://b.example.com/"}`, want: "https://b.example.com/"},
		{name: "non-string iss", payload: `{"iss":123}`, wantErr: true},
		{name: "non-object payload", payload: `["iss"]`, wantErr: true},
		{name: "invalid JSON", payload: `not json`, wantErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := unverifiedIssuer([]byte(tc.payload))

			if tc.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestExtractAndValidateClaims_IssuerBinding(t *testing.T) {
	const (
		issuer   = "https://a.example.com/"
		audience = "https://api.example.com/"
	)
	secret := []byte("issuer-a-secret-0123456789abcdef")

	v, err := New(
		WithKeyFunc(func(context.Context) (any, error) { return secret, nil }),
		WithAlgorithm(HS256),
		WithIssuers([]string{issuer, "https://b.example.com/"}),
		WithAudience(audience),
	)
	require.NoError(t, err)

	parse := func(t *testing.T, tokenString string) jwt.Token {
		t.Helper()
		token, err := v.parseToken(context.Background(), tokenString, secret)
		require.NoError(t, err)
		return token
	}

	withIssuer := generateTestToken(t, issuer, audience, secret)
	withoutIssuer := generateTestTokenWithoutIssuer(t, audience, secret)

	t.Run("accepts a token whose issuer is the selected issuer", func(t *testing.T) {
		claims, err := v.extractAndValidateClaims(context.Background(), parse(t, withIssuer), withIssuer, issuer)

		require.NoError(t, err)
		assert.Equal(t, issuer, claims.RegisteredClaims.Issuer)
	})

	testCases := []struct {
		name           string
		tokenString    string
		selectedIssuer string
	}{
		{name: "rejects a different issuer", tokenString: withIssuer, selectedIssuer: "https://b.example.com/"},
		{name: "rejects an issuer differing only in case", tokenString: withIssuer, selectedIssuer: "HTTPS://A.EXAMPLE.COM/"},
		{name: "rejects a token without an issuer", tokenString: withoutIssuer, selectedIssuer: issuer},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := v.extractAndValidateClaims(context.Background(), parse(t, tc.tokenString), tc.tokenString, tc.selectedIssuer)

			assert.Nil(t, claims)
			var validationErr *core.ValidationError
			require.ErrorAs(t, err, &validationErr)
			assert.Equal(t, core.ErrorCodeInvalidIssuer, validationErr.Code)
			assert.Contains(t, err.Error(), "does not match the issuer used for key selection")
		})
	}
}
