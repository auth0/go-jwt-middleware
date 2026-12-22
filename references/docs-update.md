# Docs Update Rules

## Tracked Documents

| Doc | Covers | Status |
|-----|--------|--------|
| `README.md` | Installation, quick-start, usage, configuration, error handling, examples index | present |
| `examples/` | Runnable sample apps: echo, gin, iris, grpc, DPoP variants, multi-issuer, dynamic issuer | present |
| `EXAMPLES.md` | Standalone inline code samples | ❌ missing |
| `skills/<feature>/SKILL.md` | Agent guidance per feature (`mfa`, `organizations`): minimum version, the working call sequence, gotchas | present |

## Code-to-Docs Mapping (library)

| When this changes | Update these docs |
|-------------------|-------------------|
| Exported type, function, or method added, removed, or renamed | `README.md` (usage / configuration sections) + affected `examples/` apps |
| Constructor option (`WithXxx`) added, removed, or renamed | `README.md` (configuration section) |
| JWT validation behavior (issuer, audience, algorithm, DPoP, RFC 8693 claims) | `README.md` (configuration / usage) + `examples/` apps demonstrating that behavior |
| Go version requirement or module path changed | `README.md` (Getting Started / Installation) |
| New framework integration added | `README.md` (examples section) + new app under `examples/` |
| Error type or `WWW-Authenticate` format changed | `README.md` (Error Handling section) |
| Behaviour, API, option, default, or error of a feature that has a skill | `skills/<feature>/SKILL.md`: code sample, Gotchas, and the **Minimum version** line (the release the change ships in) |
| API of a feature that has a skill removed, renamed, or deprecated | `skills/<feature>/SKILL.md`: remove or replace every mention; a skill must never describe an API that no longer exists |

Skills: edit only the affected `skills/<feature>/SKILL.md`. Skip it when the change doesn't alter how the feature is used (refactors, internal fixes, tests). Don't edit `metadata.library_version` in a feature PR: the release sets it through `.shiprc`. A new skill must be listed in the `.shiprc` `files` with the `library_version: {MAJOR}.{MINOR}.{PATCH}` pattern, or the release won't bump it; `skills_test.go` fails when it is missing.

> When you touch code that maps to a doc above, update that doc **in the same PR** — do not defer.

## Notes on `examples/` apps
Each example has its own `go.mod`. When the public API changes, update both the example source and its `go.mod`. `make test-examples` catches broken examples before merge.
