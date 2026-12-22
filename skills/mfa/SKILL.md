---
name: mfa
description: Use when gating a Go API route on an MFA step-up scope with go-jwt-middleware — rejecting tokens that lack the scope with a 403.
metadata:
  library_version: 3.4.1
---

# go-jwt-middleware — MFA

**Minimum version:** `github.com/auth0/go-jwt-middleware/v3` v3.0.0.

This is a resource server; it doesn't run MFA. The tenant issues the step-up scope (e.g. `transfer:funds`) only after MFA, so the API enforces it by rejecting a token that lacks it with a 403, keeping the existing scopes on the route.

- Use the `/v3` module (`/v3/jwks`, `/v3/validator`); `/v2` and the bare v1 path are older majors.
- Write a `requireScope(scope, next)` wrapper that reads claims with `jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())` (v2's `ContextKey{}` is not exported in v3), checks `scope` on your `validator.CustomClaims` type (registered with `validator.WithCustomClaims`), and writes the 403 `insufficient_scope` itself; the SDK's error handler only emits 400/401/500. Chain it inside `middleware.CheckJWT`; never re-parse the `Authorization` header.
- Read the issuer domain and audience from env vars, not source.

```go
type Claims struct {
	Scope string `json:"scope"`
}

// An error here is a 401 invalid_token, so don't fail on a missing scope.
func (c *Claims) Validate(context.Context) error { return nil }

func requireScope(scope string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
		if err == nil {
			if c, ok := claims.CustomClaims.(*Claims); ok && slices.Contains(strings.Fields(c.Scope), scope) {
				next.ServeHTTP(w, r)
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="api", error="insufficient_scope", scope="`+scope+`"`)
		http.Error(w, "insufficient_scope", http.StatusForbidden)
	})
}

mux.Handle("POST /api/transfers", middleware.CheckJWT(
	requireScope("write:transfers",
		requireScope("transfer:funds", http.HandlerFunc(transferHandler)))))
```

## Gotchas

- `Validate` must not reject a missing scope: any `Validate` error is a 401 `invalid_token` before your wrapper runs (the `doc.go` "scope is required" example does exactly that).
- `claims.CustomClaims` is an interface, nil without `WithCustomClaims`; use the comma-ok assertion.
- Match exact entries of `strings.Fields(scope)`, not `strings.Contains`: `transfer:funds` is a substring of `transfer:funds:admin`.
- If DPoP is enabled, send a `DPoP error="insufficient_scope", scope="..."` challenge alongside the `Bearer` one.

Tenant MFA setup, the step-up protocol values (`acr_values`, `max_age=0`), `amr` claim values, and MFA error codes are SDK-independent and not covered here.
