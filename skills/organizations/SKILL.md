---
name: organizations
description: Use when enforcing Auth0 Organizations on a Go API built with go-jwt-middleware — reading and requiring org_id on validated access tokens.
metadata:
  library_version: 3.4.1
---

# go-jwt-middleware — Organizations

**Minimum version:** `github.com/auth0/go-jwt-middleware/v3` v3.3.0 for `RegisteredClaims.OrgID`. On older v3, add ``OrgID string `json:"org_id"` `` to your `validator.CustomClaims` type, register it with `validator.WithCustomClaims`, and read `claims.CustomClaims` (type-asserted) instead of `claims.RegisteredClaims.OrgID`.

`org_id` is parsed into `RegisteredClaims`. Check it per route after `CheckJWT`.

```go
func requireOrg(orgID string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
		if err != nil || orgID == "" || claims.RegisteredClaims.OrgID != orgID {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

mux.Handle("GET /api/org/members", middleware.CheckJWT(requireOrg(acmeOrgID, http.HandlerFunc(membersHandler))))
```

## Gotchas

- Fail closed: an unset expected org and an absent `org_id` are both `""`, so reject empty on either side.
- Compare `RegisteredClaims.OrgID`, never `OrgName` alone: names can be renamed and reused; `OrgName` is at most an extra check.

Tenant setup (application organization settings, connections, invitation prerequisites), the invitation link format, and `org_id`/`org_name` token semantics are SDK-independent and not covered here.
