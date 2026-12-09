# Change Log

## [Unreleased]

**Added**
- feat(jwks): refetch the JWKS when a token's `kid` is not in the cache [\#470](https://github.com/auth0/go-jwt-middleware/issues/470) ([noamcohen97](https://github.com/noamcohen97))

## [v3.4.1](https://github.com/auth0/go-jwt-middleware/tree/v3.4.1) (2026-12-08)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v3.4.0...v3.4.1)

**Fixed**
- fix: skip keys that cannot be parsed when loading the JWKS [\#486](https://github.com/auth0/go-jwt-middleware/pull/486) ([frederikprijck](https://github.com/frederikprijck))
- fix: do not load a truncated JWKS when leaving out keys of an unknown type [\#487](https://github.com/auth0/go-jwt-middleware/pull/487) ([frederikprijck](https://github.com/frederikprijck))
- fix: normalize the DPoP htu claim and request URL before comparing [\#489](https://github.com/auth0/go-jwt-middleware/pull/489) ([developerkunal](https://github.com/developerkunal))

**Security**
- fix(validator): bind verified token to the issuer used for key selection [1a0ef27](https://github.com/auth0/go-jwt-middleware/commit/1a0ef272c1c7e36d8b70a78d7ff8c0f2b7a70d16) ([developerkunal](https://github.com/developerkunal))

## [v3.4.0](https://github.com/auth0/go-jwt-middleware/tree/v3.4.0) (2026-10-14)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v3.3.0...v3.4.0)

**Added**
- feat(core): expose DPoP proof jti in DPoPContext [\#453](https://github.com/auth0/go-jwt-middleware/pull/453) ([developerkunal](https://github.com/developerkunal))

## [v3.3.0](https://github.com/auth0/go-jwt-middleware/tree/v3.3.0) (2026-07-31)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v3.2.0...v3.3.0)

**Added**
- feat(validator): parse and expose On-Behalf-Of / Token Exchange claims per RFC 8693 [\#407](https://github.com/auth0/go-jwt-middleware/pull/407) ([developerkunal](https://github.com/developerkunal))

**Fixed**
- fix(validator): select JWKS keys that omit the optional alg member [\#426](https://github.com/auth0/go-jwt-middleware/pull/426) ([developerkunal](https://github.com/developerkunal))

## [v3.2.0](https://github.com/auth0/go-jwt-middleware/tree/v3.2.0) (2026-05-15)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v3.1.0...v3.2.0)

**Added**
- feat(validator): add WithRegisteredClaimsValidator option [\#394](https://github.com/auth0/go-jwt-middleware/pull/394) ([developerkunal](https://github.com/developerkunal))
- feat: Add native gRPC integration support [\#377](https://github.com/auth0/go-jwt-middleware/pull/377) ([developerkunal](https://github.com/developerkunal))

## [v3.1.0](https://github.com/auth0/go-jwt-middleware/tree/v3.1.0) (2026-04-09)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v3.0.0...v3.1.0)

**Added**
- feat(MCD): implement multiple custom domains support [\#368](https://github.com/auth0/go-jwt-middleware/pull/368) ([developerkunal](https://github.com/developerkunal))

## [v3.0.0](https://github.com/auth0/go-jwt-middleware/tree/v3.0.0) (2026-01-19)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.3.1...v3.0.0)

**BEFORE YOU UPGRADE**

- This is a major release that includes breaking changes. Please see [MIGRATION_GUIDE.md](MIGRATION_GUIDE.md) before upgrading. This release will require changes to your application.

### Added

* Pure options pattern for validator, middleware, and JWKS provider ([#357](https://github.com/auth0/go-jwt-middleware/pull/357), [#358](https://github.com/auth0/go-jwt-middleware/pull/358), [#360](https://github.com/auth0/go-jwt-middleware/pull/360))
* DPoP (Demonstrating Proof-of-Possession) support per RFC 9449 ([#363](https://github.com/auth0/go-jwt-middleware/pull/363))
* Framework-agnostic core package for reusable validation logic ([#356](https://github.com/auth0/go-jwt-middleware/pull/356))
* Type-safe claims retrieval with generics (`GetClaims[T]()`, `MustGetClaims[T]()`, `HasClaims()`)
* Structured logging support compatible with `log/slog`
* Support for 14 signature algorithms (HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, ES256K, EdDSA)
* Enhanced error responses with RFC 6750 compliance
* Trusted proxy configuration for DPoP behind reverse proxies
* Multiple issuer and audience support with new APIs
* Documentation and linting configuration ([#361](https://github.com/auth0/go-jwt-middleware/pull/361))

### Changed

* Migrated from square/go-jose to lestrrat-go/jwx v3 ([#358](https://github.com/auth0/go-jwt-middleware/pull/358))
* Module path updated to `github.com/auth0/go-jwt-middleware/v3` ([#355](https://github.com/auth0/go-jwt-middleware/pull/355))
* Minimum Go version updated to 1.24 ([#355](https://github.com/auth0/go-jwt-middleware/pull/355))
* Update examples for v3 module path and new APIs

### Breaking

* Pure options pattern: All constructors (`New()`) now require functional options instead of positional parameters
* Context key: `ContextKey{}` is no longer exported - use `GetClaims[T]()` helper function
* Custom claims now use generics for type safety
* `TokenExtractor` returns `ExtractedToken` (with scheme) instead of `string`
* Type naming: `ExclusionUrlHandler` renamed to `ExclusionURLHandler`

### Migration Example

**v2:**
```go
// Validator with positional parameters
jwtValidator, err := validator.New(
    keyFunc,
    validator.RS256,
    "https://issuer.example.com/",
    []string{"my-api"},
)

// Middleware
middleware := jwtmiddleware.New(jwtValidator.ValidateToken)

// Claims access via context key
claims := r.Context().Value(jwtmiddleware.ContextKey{}).(*validator.ValidatedClaims)
```

**v3:**
```go
// Validator with pure options
jwtValidator, err := validator.New(
    validator.WithKeyFunc(keyFunc),
    validator.WithAlgorithm(validator.RS256),
    validator.WithIssuer("https://issuer.example.com/"),
    validator.WithAudience("my-api"),
)

// Middleware with options
middleware, err := jwtmiddleware.New(
    jwtmiddleware.WithValidator(jwtValidator),
)

// Type-safe claims with generics
claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
```

See [MIGRATION_GUIDE.md](MIGRATION_GUIDE.md) for complete migration instructions.

---

## [v3.0.0-beta.0](https://github.com/auth0/go-jwt-middleware/tree/v3.0.0-beta.0) (2026-01-09)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.3.1...v3.0.0-beta.0)

**BEFORE YOU UPGRADE**

- This is a major release that includes breaking changes. Please see [MIGRATION_GUIDE.md](MIGRATION_GUIDE.md) before upgrading. This release will require changes to your application.

### Added

* Pure options pattern for validator, middleware, and JWKS provider ([#357](https://github.com/auth0/go-jwt-middleware/pull/357), [#358](https://github.com/auth0/go-jwt-middleware/pull/358), [#360](https://github.com/auth0/go-jwt-middleware/pull/360))
* DPoP (Demonstrating Proof-of-Possession) support per RFC 9449 ([#363](https://github.com/auth0/go-jwt-middleware/pull/363))
* Framework-agnostic core package for reusable validation logic ([#356](https://github.com/auth0/go-jwt-middleware/pull/356))
* Type-safe claims retrieval with generics (`GetClaims[T]()`, `MustGetClaims[T]()`, `HasClaims()`)
* Structured logging support compatible with `log/slog`
* Support for 14 signature algorithms (HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512, ES256K, EdDSA)
* Enhanced error responses with RFC 6750 compliance
* Trusted proxy configuration for DPoP behind reverse proxies
* Multiple issuer and audience support with new APIs
* Documentation and linting configuration ([#361](https://github.com/auth0/go-jwt-middleware/pull/361))

### Changed

* Migrated from square/go-jose to lestrrat-go/jwx v3 ([#358](https://github.com/auth0/go-jwt-middleware/pull/358))
* Module path updated to `github.com/auth0/go-jwt-middleware/v3` ([#355](https://github.com/auth0/go-jwt-middleware/pull/355))
* Minimum Go version updated to 1.24 ([#355](https://github.com/auth0/go-jwt-middleware/pull/355))
* Update examples for v3 module path and new APIs

### Breaking

* Pure options pattern: All constructors (`New()`) now require functional options instead of positional parameters
* Context key: `ContextKey{}` is no longer exported - use `GetClaims[T]()` helper function
* Custom claims now use generics for type safety
* `TokenExtractor` returns `ExtractedToken` (with scheme) instead of `string`
* Type naming: `ExclusionUrlHandler` renamed to `ExclusionURLHandler`

### Migration Example

**v2:**
```go
// Validator with positional parameters
jwtValidator, err := validator.New(
    keyFunc,
    validator.RS256,
    "https://issuer.example.com/",
    []string{"my-api"},
)

// Middleware
middleware := jwtmiddleware.New(jwtValidator.ValidateToken)

// Claims access via context key
claims := r.Context().Value(jwtmiddleware.ContextKey{}).(*validator.ValidatedClaims)
```

**v3:**
```go
// Validator with pure options
jwtValidator, err := validator.New(
    validator.WithKeyFunc(keyFunc),
    validator.WithAlgorithm(validator.RS256),
    validator.WithIssuer("https://issuer.example.com/"),
    validator.WithAudience("my-api"),
)

// Middleware with options
middleware, err := jwtmiddleware.New(
    jwtmiddleware.WithValidator(jwtValidator),
)

// Type-safe claims with generics
claims, err := jwtmiddleware.GetClaims[*validator.ValidatedClaims](r.Context())
```

See [MIGRATION_GUIDE.md](MIGRATION_GUIDE.md) for complete migration instructions.

---

## [v2.3.1](https://github.com/auth0/go-jwt-middleware/tree/v2.3.1) (2025-11-20)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.3.0...v2.3.1)

**Security**
- security: CVE-2025-27144 mitigation for v2.3.1 [\#344](https://github.com/auth0/go-jwt-middleware/pull/344) ([developerkunal](https://github.com/developerkunal))

## [v2.3.0](https://github.com/auth0/go-jwt-middleware/tree/v2.3.0) (2025-03-05)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.2.2...v2.3.0)

**Added**
- Bump Go version to 1.23 and update example dependencies [\#328](https://github.com/auth0/go-jwt-middleware/pull/328) ([developerkunal](https://github.com/developerkunal))
- [GH-288] Add Support for `WithSynchronousRefresh` Option in `CachingProvider` for Blocking/Non-Blocking Key Refresh [\#314](https://github.com/auth0/go-jwt-middleware/pull/314) ([developerkunal](https://github.com/developerkunal))
- [SDK-5703] [GH-283] Add support for exclusion URLs in JWT middleware [\#319](https://github.com/auth0/go-jwt-middleware/pull/319) ([developerkunal](https://github.com/developerkunal))

**Fixed**
- fix(oidc): Validate HTTP response status and improve error messaging in OIDC (#308) [\#316](https://github.com/auth0/go-jwt-middleware/pull/316) ([developerkunal](https://github.com/developerkunal))

## [v2.2.2](https://github.com/auth0/go-jwt-middleware/tree/v2.2.2) (2024-08-23)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.2.1...v2.2.2)

**Security**
- Bump gopkg.in/go-jose/go-jose.v2 from 2.6.2 to 2.6.3 [\#258](https://github.com/auth0/go-jwt-middleware/pull/258) ([dependabot[bot]](https://github.com/apps/dependabot))

## [v2.2.1](https://github.com/auth0/go-jwt-middleware/tree/v2.2.1) (2024-01-22)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.2.0...v2.2.1)

**Security**
- Bump golang.org/x/crypto from 0.4.0 to 0.17.0 [\#234](https://github.com/auth0/go-jwt-middleware/pull/234) ([dependabot[bot]](https://github.com/apps/dependabot))
- Bump gopkg.in/go-jose/go-jose.v2 from 2.6.1 to 2.6.2 [\#229](https://github.com/auth0/go-jwt-middleware/pull/229) ([dependabot[bot]](https://github.com/apps/dependabot))

## [v2.2.0](https://github.com/auth0/go-jwt-middleware/tree/v2.2.0) (2023-12-01)
[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.1.0...v2.2.0)

**Added**
- add echo example [\#208](https://github.com/auth0/go-jwt-middleware/pull/208) ([mehulgohil](https://github.com/mehulgohil))
- added example for iris web framework [\#199](https://github.com/auth0/go-jwt-middleware/pull/199) ([mehulgohil](https://github.com/mehulgohil))

**Changed**
- ESD-32688: Improve locking and blocking associated with key retrieval [\#225](https://github.com/auth0/go-jwt-middleware/pull/225) ([ewanharris](https://github.com/ewanharris))
- Replace deprecated pkg/errors in favor of Go's standard library [\#189](https://github.com/auth0/go-jwt-middleware/pull/189) ([molaga](https://github.com/molaga))
- Replace square/go-jose with go-jose/go-jose [\#188](https://github.com/auth0/go-jwt-middleware/pull/188) ([sergiught](https://github.com/sergiught))
- Fail to instantiate validator when audience is an empty string [\#183](https://github.com/auth0/go-jwt-middleware/pull/183) ([sergiught](https://github.com/sergiught))

<a name="v2.1.0"></a>
## [v2.1.0](https://github.com/auth0/go-jwt-middleware/tree/v2.1.0) (2022-11-02)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.0.1...v2.1.0)

### Added

* Allow setting a custom `http.Client` on the `jwks.Provider` ([#151](https://github.com/auth0/go-jwt-middleware/pull/146))
* Add example tests ([#157](https://github.com/auth0/go-jwt-middleware/pull/157))
* Add example for the `gin` web framework ([#175](https://github.com/auth0/go-jwt-middleware/pull/175))

### Fixed

* Fix `CookieTokenExtractor` to not throw error when no cookie present ([#172](https://github.com/auth0/go-jwt-middleware/pull/172))
* Fix panic threat when using type-cast for `customClaims` in `validator` ([#165](https://github.com/auth0/go-jwt-middleware/pull/165))
* Fix authentication error when setting multiple audiences on `validator` ([#176](https://github.com/auth0/go-jwt-middleware/pull/176)) 


<a name="v2.0.1"></a>
## [v2.0.1](https://github.com/auth0/go-jwt-middleware/tree/v2.0.1) (2022-03-21)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.0.0...v2.0.1)

### Security

* Update Crypto dependency ([#146](https://github.com/auth0/go-jwt-middleware/pull/146))


<a name="v2.0.0"></a>
## [v2.0.0](https://github.com/auth0/go-jwt-middleware/tree/v2.0.0) (2022-01-19)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v1.0.1...v2.0.0)

**BEFORE YOU UPGRADE**

- This is a major release that includes breaking changes. Please see [MIGRATION_GUIDE](MIGRATION_GUIDE.md) before
  upgrading. This release will require changes to your application.

### Added

* Use github.com/pkg/errors ([#98](https://github.com/auth0/go-jwt-middleware/issues/98))
* Add a migration guide ([#99](https://github.com/auth0/go-jwt-middleware/issues/99))
* Add cookie token extractor ([#93](https://github.com/auth0/go-jwt-middleware/issues/93), [#63](https://github.com/auth0/go-jwt-middleware/issues/63))
* Add token validator using square/go-jose.v2 ([#84](https://github.com/auth0/go-jwt-middleware/issues/84), [#81](https://github.com/auth0/go-jwt-middleware/issues/81), [#79](https://github.com/auth0/go-jwt-middleware/issues/79), [#74](https://github.com/auth0/go-jwt-middleware/issues/74), [#53](https://github.com/auth0/go-jwt-middleware/issues/53))
* Add allowed signing algorithms in validator ([#128](https://github.com/auth0/go-jwt-middleware/pull/128))
* Add issuer and audience as required params in validator ([#119](https://github.com/auth0/go-jwt-middleware/pull/119))
* Add support for jwks

### Changed

* Update docs ([#72](https://github.com/auth0/go-jwt-middleware/issues/72))
* Reorganize imports across the project
* Reorder fields to use less memory
* Split jwtmiddleware into multiple files

### Breaking

* Simplify JWT library functionality into an interface ([#77](https://github.com/auth0/go-jwt-middleware/issues/77))
* Rename Claims to RegisteredClaims in validator pkg
* Refactor main middleware ([#90](https://github.com/auth0/go-jwt-middleware/issues/90), [#51](https://github.com/auth0/go-jwt-middleware/issues/51), [#51](https://github.com/auth0/go-jwt-middleware/issues/52))
* Write back error messages on DefaultErrorHandler

### Fixed

* Fix code smells and code style


<a name="v2.0.0-beta.1"></a>
## [v2.0.0-beta.1](https://github.com/auth0/go-jwt-middleware/tree/v2.0.0-beta.1) (2022-01-06)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v2.0.0-beta...v2.0.0-beta.1)

### Changed

* Improved how we pass CustomClaims to Validator for concurrent scenarios ([#134](https://github.com/auth0/go-jwt-middleware/pull/134))

<a name="v2.0.0-beta"></a>
## [v2.0.0-beta](https://github.com/auth0/go-jwt-middleware/tree/v2.0.0-beta) (2021-12-08)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v1.0.1...v2.0.0-beta)

**BEFORE YOU UPGRADE**

- This is a major release that includes breaking changes. Please see [MIGRATION_GUIDE](MIGRATION_GUIDE.md) before
upgrading. This release will require changes to your application.

### Added

* Use github.com/pkg/errors ([#98](https://github.com/auth0/go-jwt-middleware/issues/98))
* Add a migration guide ([#99](https://github.com/auth0/go-jwt-middleware/issues/99))
* Add cookie token extractor ([#93](https://github.com/auth0/go-jwt-middleware/issues/93), [#63](https://github.com/auth0/go-jwt-middleware/issues/63))
* Add token validator using square/go-jose.v2 ([#84](https://github.com/auth0/go-jwt-middleware/issues/84), [#81](https://github.com/auth0/go-jwt-middleware/issues/81), [#79](https://github.com/auth0/go-jwt-middleware/issues/79), [#74](https://github.com/auth0/go-jwt-middleware/issues/74), [#53](https://github.com/auth0/go-jwt-middleware/issues/53))
* Add allowed signing algorithms in validator ([#128](https://github.com/auth0/go-jwt-middleware/pull/128))
* Add issuer and audience as required params in validator ([#119](https://github.com/auth0/go-jwt-middleware/pull/119))
* Add support for jwks

### Changed

* Update docs ([#72](https://github.com/auth0/go-jwt-middleware/issues/72))
* Reorganize imports across the project
* Reorder fields to use less memory
* Split jwtmiddleware into multiple files

### Breaking

* Simplify JWT library functionality into an interface ([#77](https://github.com/auth0/go-jwt-middleware/issues/77))
* Rename Claims to RegisteredClaims in validator pkg
* Refactor main middleware ([#90](https://github.com/auth0/go-jwt-middleware/issues/90), [#51](https://github.com/auth0/go-jwt-middleware/issues/51), [#51](https://github.com/auth0/go-jwt-middleware/issues/52))
* Write back error messages on DefaultErrorHandler

### Fixed

* Fix code smells and code style

  
<a name="v1.0.1"></a>
## [v1.0.1](https://github.com/auth0/go-jwt-middleware/tree/v1.0.1) (2021-06-21)

[Full Changelog](https://github.com/auth0/go-jwt-middleware/compare/v1.0.0...v1.0.1)

### Added

* Add .github Setup ([#85](https://github.com/auth0/go-jwt-middleware/issues/85))

### Changed

* Update how to handle jwtMiddleware in Martini ([#78](https://github.com/auth0/go-jwt-middleware/issues/78))
* Isolate example-only dependencies ([#94](https://github.com/auth0/go-jwt-middleware/issues/94))

### Fixed

* Fix broken blog link ([#83](https://github.com/auth0/go-jwt-middleware/issues/83))
  
  
<a name="v1.0.0"></a>
## [v1.0.0](https://github.com/auth0/go-jwt-middleware/tree/v1.0.0) (2021-01-06)

### Added

* Add algorithm check as option
* Wrap errors with %w instead of %v ([#68](https://github.com/auth0/go-jwt-middleware/issues/68))
* Use builtin request context
* Support Go modules ([#65](https://github.com/auth0/go-jwt-middleware/issues/65))
* Add a simple function for logging
* Add ability to disable auth for preflight requests
* Add JWT Middleware for Go
* Add valid check
* Add a bunch of different ways to extract a token from a request
* Add additional documentation
* Add Martini example
* Add a test case using negroni

### Changed

* Update FromAuthHeader to use strings.Fields instead of splitting strings by space to make parsing logic more robust
([#11](https://github.com/auth0/go-jwt-middleware/issues/11))
* Replace "github.com/codegangsta/negroni" ([#32](https://github.com/auth0/go-jwt-middleware/issues/32))
* Reformat examples to use new Claims type ([#57](https://github.com/auth0/go-jwt-middleware/issues/57))
* Refactor code to use logf method
* Disabling auth on OPTIONS now default behavior
* Basic cleanups for golint ([#56](https://github.com/auth0/go-jwt-middleware/issues/56))


### Fixed

* Fix CredentialsOptional flag being ignored
* Fix the examples


### Security

* Update jwt-go to v4 to address CVE-2020-26160 ([#69](https://github.com/auth0/go-jwt-middleware/issues/69))
