package validator

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/auth0/go-jwt-middleware/v3/core"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	typesTestIssuer   = "https://issuer.example.com/"
	typesTestAudience = "my-api"
)

var typesTestSecret = []byte("0123456789abcdef0123456789abcdef")

// mintTypedToken signs an HS256 token with jws.Sign, which (unlike jwt.Sign)
// does not add a default typ header. A nil typ leaves the typ header out
// entirely, while a non-nil typ (including the empty string) sets it.
func mintTypedToken(t *testing.T, typ *string) string {
	t.Helper()

	token, err := jwt.NewBuilder().
		Issuer(typesTestIssuer).
		Subject("user-1").
		Audience([]string{typesTestAudience}).
		Expiration(time.Now().Add(time.Hour)).
		Build()
	require.NoError(t, err)

	payload, err := json.Marshal(token)
	require.NoError(t, err)

	headers := jws.NewHeaders()
	if typ != nil {
		require.NoError(t, headers.Set(jws.TypeKey, *typ))
	}

	signed, err := jws.Sign(payload, jws.WithKey(jwa.HS256(), typesTestSecret, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)

	// Guard against the helper silently adding a typ: confirm what is on the wire.
	rawHeader, err := base64.RawURLEncoding.DecodeString(strings.SplitN(string(signed), ".", 2)[0])
	require.NoError(t, err)
	var decoded map[string]any
	require.NoError(t, json.Unmarshal(rawHeader, &decoded))
	gotTyp, hasTyp := decoded["typ"]
	if typ == nil {
		require.False(t, hasTyp, "token must have no typ header")
	} else {
		require.True(t, hasTyp)
		require.Equal(t, *typ, gotTyp)
	}
	return string(signed)
}

func strPtr(s string) *string { return &s }

func newTypesValidator(t *testing.T, keyCalls, resolverCalls *int, opts ...Option) *Validator {
	t.Helper()

	base := []Option{
		WithKeyFunc(func(context.Context) (any, error) {
			if keyCalls != nil {
				*keyCalls++
			}
			return typesTestSecret, nil
		}),
		WithAlgorithm(HS256),
		WithIssuersResolver(func(context.Context) ([]string, error) {
			if resolverCalls != nil {
				*resolverCalls++
			}
			return []string{typesTestIssuer}, nil
		}),
		WithAudience(typesTestAudience),
	}
	v, err := New(append(base, opts...)...)
	require.NoError(t, err)
	return v
}

func TestValidator_AllowedTypes_DefaultUnchanged(t *testing.T) {
	testCases := []struct {
		name string
		typ  *string
	}{
		{name: "typ JWT", typ: strPtr("JWT")},
		{name: "typ at+jwt", typ: strPtr("at+jwt")},
		{name: "no typ", typ: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := newTypesValidator(t, nil, nil)

			_, err := v.ValidateToken(context.Background(), mintTypedToken(t, tc.typ))
			require.NoError(t, err)
		})
	}
}

func TestValidator_AllowedTypes_OptIn(t *testing.T) {
	testCases := []struct {
		name    string
		allowed []string
		typ     *string
		wantErr bool
	}{
		{name: "accepts at+jwt", allowed: []string{"at+jwt"}, typ: strPtr("at+jwt")},
		{name: "accepts AT+JWT", allowed: []string{"at+jwt"}, typ: strPtr("AT+JWT")},
		{name: "accepts application/at+jwt", allowed: []string{"at+jwt"}, typ: strPtr("application/at+jwt")},
		{name: "accepts Application/AT+JWT", allowed: []string{"at+jwt"}, typ: strPtr("Application/AT+JWT")},
		{name: "option with prefix accepts bare token typ", allowed: []string{"application/at+jwt"}, typ: strPtr("at+jwt")},
		{name: "option with mixed case accepts prefixed token typ", allowed: []string{"Application/AT+JWT"}, typ: strPtr("application/at+jwt")},
		{name: "accepts any of several allowed types", allowed: []string{"at+jwt", "custom+jwt"}, typ: strPtr("custom+jwt")},
		{name: "rejects JWT", allowed: []string{"at+jwt"}, typ: strPtr("JWT"), wantErr: true},
		{name: "rejects id_token", allowed: []string{"at+jwt"}, typ: strPtr("id_token"), wantErr: true},
		{name: "rejects missing typ", allowed: []string{"at+jwt"}, typ: nil, wantErr: true},
		{name: "rejects empty typ", allowed: []string{"at+jwt"}, typ: strPtr(""), wantErr: true},
		{name: "rejects typ with parameters", allowed: []string{"at+jwt"}, typ: strPtr("application/at+jwt;x=1"), wantErr: true},
		{name: "rejects typ with surrounding whitespace", allowed: []string{"at+jwt"}, typ: strPtr(" at+jwt"), wantErr: true},
		{name: "rejects prefix with nested path", allowed: []string{"at+jwt"}, typ: strPtr("application/x/at+jwt"), wantErr: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := newTypesValidator(t, nil, nil, WithAllowedTypes(tc.allowed))

			_, err := v.ValidateToken(context.Background(), mintTypedToken(t, tc.typ))
			if !tc.wantErr {
				require.NoError(t, err)
				return
			}

			require.Error(t, err)
			var validationErr *core.ValidationError
			require.True(t, errors.As(err, &validationErr))
			assert.Equal(t, core.ErrorCodeInvalidToken, validationErr.Code)
			assert.Equal(t, "access token typ header is not allowed", validationErr.Message)
			if tc.typ != nil && *tc.typ != "" {
				assert.NotContains(t, validationErr.Message, *tc.typ)
			}
		})
	}
}

func TestValidator_AllowedTypes_DetailsCarryRawTypOnly(t *testing.T) {
	v := newTypesValidator(t, nil, nil, WithAllowedTypes([]string{"at+jwt"}))

	_, err := v.ValidateToken(context.Background(), mintTypedToken(t, strPtr("JWT")))
	require.Error(t, err)

	var validationErr *core.ValidationError
	require.True(t, errors.As(err, &validationErr))
	assert.NotContains(t, validationErr.Message, "JWT")
	require.Error(t, validationErr.Details)
	assert.Contains(t, validationErr.Details.Error(), "JWT")
}

func TestValidator_AllowedTypes_RejectsBeforeKeyAndIssuerResolution(t *testing.T) {
	testCases := []struct {
		name string
		typ  *string
	}{
		{name: "wrong typ", typ: strPtr("JWT")},
		{name: "missing typ", typ: nil},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var keyCalls, resolverCalls int
			v := newTypesValidator(t, &keyCalls, &resolverCalls, WithAllowedTypes([]string{"at+jwt"}))

			_, err := v.ValidateToken(context.Background(), mintTypedToken(t, tc.typ))
			require.Error(t, err)
			assert.Zero(t, keyCalls, "keyFunc must not be called")
			assert.Zero(t, resolverCalls, "issuers resolver must not be called")
		})
	}

	t.Run("accepted typ does reach key and issuer resolution", func(t *testing.T) {
		var keyCalls, resolverCalls int
		v := newTypesValidator(t, &keyCalls, &resolverCalls, WithAllowedTypes([]string{"at+jwt"}))

		_, err := v.ValidateToken(context.Background(), mintTypedToken(t, strPtr("at+jwt")))
		require.NoError(t, err)
		assert.Equal(t, 1, keyCalls)
		assert.Equal(t, 1, resolverCalls)
	})
}

func TestWithAllowedTypes_OptionErrors(t *testing.T) {
	testCases := []struct {
		name    string
		types   []string
		wantErr string
	}{
		{name: "nil slice", types: nil, wantErr: "allowed types cannot be empty"},
		{name: "empty slice", types: []string{}, wantErr: "allowed types cannot be empty"},
		{name: "empty entry", types: []string{"at+jwt", ""}, wantErr: "allowed type at index 1 cannot be empty"},
		{name: "prefix only entry", types: []string{"application/"}, wantErr: "allowed type at index 0 has no subtype"},
		{name: "prefix only entry mixed case", types: []string{"at+jwt", "Application/"}, wantErr: "allowed type at index 1 has no subtype"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			v := &Validator{}
			err := WithAllowedTypes(tc.types)(v)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
			assert.Empty(t, v.allowedTypes)
		})
	}
}

func TestWithAllowedTypes_StoresNormalizedCopy(t *testing.T) {
	input := []string{"Application/AT+JWT", "Custom+JWT"}
	v := &Validator{}
	require.NoError(t, WithAllowedTypes(input)(v))

	assert.Equal(t, []string{"at+jwt", "custom+jwt"}, v.allowedTypes)
	assert.Equal(t, []string{"Application/AT+JWT", "Custom+JWT"}, input, "caller slice must not be modified")

	input[0] = "mutated"
	assert.Equal(t, "at+jwt", v.allowedTypes[0], "later changes to the caller slice must not affect the validator")
}

func TestNormalizeType(t *testing.T) {
	testCases := []struct {
		in   string
		want string
	}{
		{in: "at+jwt", want: "at+jwt"},
		{in: "AT+JWT", want: "at+jwt"},
		{in: "application/at+jwt", want: "at+jwt"},
		{in: "Application/AT+JWT", want: "at+jwt"},
		{in: "application/", want: "application/"},
		{in: "application/a/b", want: "application/a/b"},
		{in: "text/at+jwt", want: "text/at+jwt"},
		{in: " at+jwt", want: " at+jwt"},
		{in: "at+jwt;x=1", want: "at+jwt;x=1"},
	}

	for _, tc := range testCases {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.want, normalizeType(tc.in))
		})
	}
}
