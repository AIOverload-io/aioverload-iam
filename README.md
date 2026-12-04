> **ARCHIVED — development moved to the monorepo.**
> Canonical development of this crate now lives in
> [AIOverload-io/aioverload-platform](https://github.com/AIOverload-io/aioverload-platform)
> at `crates/aioverload-iam (+ -iam-server, -iam-cli)` (imported with full history; see commit `a818163`).
> This repository is kept read-only for its history, tags and releases —
> please do not open issues or PRs here.

# aioverload-iam

Identity and access for the AiOverload platform: who may do what, on which resource, with whom — enforced by Cedar policies generated from route contracts, deny by default, everything audited.

A cargo workspace of three crates:

| Crate | What it is |
|---|---|
| [`iam/`](iam) | `aioverload-iam` — the core library every service embeds: principals and delegation, PASETO v4 tokens, argon2id API keys, the Cedar policy store, the authorizer and the HTTP guard, scoped NATS credentials, audit events |
| [`server/`](server) | `aioverload-iam-server` — the deployable IAM API: token exchange, delegations, NATS credentials, command proofs, principal/role/API-key administration, the audit query, and the Cedar policy generator fed by route contracts |
| [`cli/`](cli) | `aioverload-iam-cli` — the admin CLI: sign in, manage principals, roles and API keys, mint delegations and NATS credentials, query the audit trail and running environments |

## The model: who may do what, on which resource, with whom

Every actor is a principal of one of three kinds — **human**, **machine** or **agent**. Authority is two datasets, both hot:

- **roles** — coarse administrative hats (`org-admin`, `operator`, `service`), read fresh from Postgres at every decision;
- **scopes** — fine-grained capabilities (`events.sandbox`, `events.audit`, ...), the units a delegation mints subsets of and NATS credentials derive subjects from.

**Agents never hold authority of their own.** A delegation mints an agent that acts on behalf of its delegator with a *strictly smaller* subset of the delegator's scopes: the requested set must be non-empty, every requested scope must be held, and equal sets are rejected. The chain travels with the token (`act` claim) and with every decision's context — the *with whom* is always answerable from the audit trail.

**A delegation is cut by its delegator or an org admin, never by the agent.** `POST /v0/delegations/{id}/revoke` writes `revoked_at` (idempotent, first writer wins) and every freshness path honors it from the next call: the guard's per-request chain check denies, agent scope derivation filters it, and the chained exchange refuses to renew. An agent renews its short-lived token by exchanging its API key again, naming the delegation it acts through (`delegation_id`, ADR-0019): the exchange validates the delegation belongs to the authenticated agent and is active, unrevoked and unexpired, then issues the token with the `act` chain and the delegation's fresh scopes — never an implicit pick among several delegations, and unchanged behavior without the field.

Machines authenticate with API keys (`aio_<uuid>_<secret>`); only an argon2id hash is stored, and verification is constant-time. Humans sign in with local passwords (argon2id too); external OIDC plugs in later behind the same `POST /v0/tokens/exchange`, without changing consumers.

Tokens are short-lived PASETO v4 public (Ed25519) via `pasetors`, minutes by default, carrying subject, kind, scopes and the delegation chain. Consumer services verify them with the public-key-only `TokenVerifier` — the issuer's secret never leaves this service, and issuer and consumer verify identically by construction.

**Command proofs** (ADR-0016) are ordinary platform tokens with two additive claims — `aud`, the exact NATS command subject, and `payload_hash`, the lowercase hex sha256 of the exact payload bytes — minted by `POST /v0/command-proofs` for at most sixty seconds. A caller can only ever prove *itself*: the proof's subject is the guard-verified principal and its `act` chain the guard-verified delegation, so a consumer recovers *which principal published these exact bytes on this exact subject* from the public key alone. Ordinary tokens carry neither claim.

**Ownership is a resource attribute, resolved by the owning service.** Cedar policies express *the environment owner or an admin* without iam ever owning the services' data: a route declares `who.owner`, the generated policy gains the clause `resource.owner.contains(principal.id)`, and at decision time the guard resolves the resource's owners through the owning service's `AttributeResolver` ([iam/src/resource.rs](iam/src/resource.rs)) — never from client input. Fail-closed everywhere: no resolver, an unreachable resolver, an unknown resource, an absent attribute — each can only deny, with the reason on the audit trail. The two-party case is the same vocabulary: a delegation's owners are its delegator and its agent, which is exactly the who-contract of `GET /v0/delegations/{id}` — the introspection consumers call to verify a delegation chain before trusting an agent.

## The guard contract for route authors

Every HTTP route passes the guard (`iam::guard`). A route declares its **action/resource contract** with its OpenAPI annotation, through the `x-aioverload-contract` extension:

```rust
#[utoipa::path(
    get,
    path = "/v0/principals/{id}",
    operation_id = "read_principal",
    tag = "admin",
    params(("id" = Uuid, Path, description = "The principal id")),
    responses((status = 200, description = "...", body = PrincipalDetail)),
    extensions(
        ("x-aioverload-contract" = json!({
            "action": "iam.principal.read",
            "access": "signed_in",
            "resource": {"kind": "Principal", "selector": {"from": "path_param", "name": "id"}},
            "who": {"roles": ["org-admin"], "self_resource": true}
        }))
    )
)]
```

The guard then, per request:

1. resolves `(method, path)` against the declared contracts — **a route without a declared contract is denied** (`403`) before any handler logic runs;
2. verifies the bearer token, loads fresh principal data (roles, scopes, disabled, the delegation chain for agents — revoked or expired delegations deny), and evaluates the single Cedar decision `authorize(principal, action, resource, context)`;
3. **audits every decision** — allow, deny, bad token, undeclared route; an allow that cannot be audited is withdrawn (fail closed).

Handlers receive the guard-verified principal through the `Authenticated` extractor and contain **zero** permission logic: no service ever checks permissions its own way. `access: "public"` routes are the single exception (today only the token exchange), and their `publicBecause` is honored by the handler: per-origin rate limiting, argon2id proofs, short-lived tokens, and every attempt audited.

Infrastructure routes (`GET /openapi.json`) are declared in the guard's public list; everything else needs a contract.

## The Cedar generation story

Policies are generated, not hand-written, and they are data:

1. **Route contracts** ride the OpenAPI annotations (`x-aioverload-contract`); the document is assembled with utoipa and served at `/openapi.json`.
2. The **generator** (`iam/src/policy_gen.rs` — the pure part every service runs over its own contracts) turns every contract into one Cedar **action** (typed with its principal kinds, resource type and the request context — actor, origin, method, path) and one **baseline policy** encoding the contract's `who` (`org-admin` in roles, or the resource being the caller itself); `server/src/policy_gen.rs` keeps the store-coupled `sync_to_store`/`load_from_store` and re-exports the rest.
3. The artifacts are **committed contracts**, diffed by CI: [contracts/cedar/schema.json](contracts/cedar/schema.json) and [contracts/cedar/baseline.cedar](contracts/cedar/baseline.cedar) — regenerate with `UPDATE_CONTRACTS=1 cargo test` after an intentional change.
4. At boot they are synced into Postgres **as data** (`cedar_schema` and `cedar_policies` tables) and loaded into the hot-reloadable policy store — authorization rules change without a release, and a failed reload keeps the last good snapshot (never a permissive fallback).
5. The generator is a registry by design: today it consumes this service's own document; the configuration lists OpenAPI sources, so other services' contracts feed the same schema as they appear.

## The API (v0 — unstable)

| Endpoint | Access | Who |
|---|---|---|
| `POST /v0/tokens/exchange` | public | the only door in: argon2id proofs, rate-limited, short-lived tokens, audited; an agent may name its `delegation_id` to act through it (chained exchange) |
| `POST /v0/delegations` | signed-in | any principal delegating a strictly smaller subset of its own scopes |
| `GET /v0/delegations/{id}` | signed-in | the delegator, the delegated agent, or org admins — the resource's owners |
| `POST /v0/delegations/{id}/revoke` | signed-in | the delegator or org admins (never the agent) — idempotent, first writer wins |
| `POST /v0/nats-credentials` | signed-in | org admins, or a service for its own principal |
| `POST /v0/command-proofs` | signed-in | any principal, for itself only: a ≤60s proof binding an exact command subject and payload hash |
| `GET /v0/principals` | signed-in | org admins |
| `POST /v0/principals` | signed-in | org admins |
| `GET /v0/principals/{id}` | signed-in | org admins, or the principal itself |
| `POST /v0/principals/{id}/roles` | signed-in | org admins |
| `POST /v0/api-keys` | signed-in | org admins |
| `GET /v0/audit` | signed-in | org admins |

Plus `GET /openapi.json` (the contract document itself). The committed baseline is [contracts/openapi.json](contracts/openapi.json).

## The audit trail

Every decision and issuance — allow, deny, delegated, revoked — is an audit event on the versioned subjects `iam.v0.audit.allow|deny|delegated|revoked`, in the common envelope of [`aioverload-events`]. The server persists every event in Postgres *first* (durable; the guard fails closed when it cannot) and publishes on the bus second (best effort). A subscriber on `iam.v0.audit.>` persists **other services'** audit events into the same queryable store behind `GET /v0/audit`.

**Security notes.** The `events.audit` scope is administrative and tightly held: the bus cannot authenticate publishers of audit events (any connection subscribed and allowed to publish on `iam.v0.audit.>` is a trusted writer), so any holder of the scope can forge events into the shared trail. Granting `events.audit` is an admin-only, sanctioned risk — treat its holders as auditors of the platform, audit every grant of it (the role-grant audit trail does), and keep the set of holders as small as the deployment allows. The Postgres trail is the durable, fail-closed record for this service's own decisions; events arriving over the bus from other services are trusted by convention (v0) — the lockdown follow-up gives the server's own publisher dedicated NATS credentials.

NATS credentials are minted as a fresh nkey + an account JWT whose publish/subscribe subjects derive from the principal's scopes (the `scope_subjects` mapping is data, seeded in the migration) — transport permissions derive from IAM, never a second system.

## SQL-first Postgres

Queries live in [server/queries/*.sql](server/queries), compile-time checked by sqlx against the schema ([server/migrations](server/migrations)), with the offline cache committed under [server/.sqlx/](server/.sqlx) and verified in CI (`cargo sqlx prepare --check`). No ORM — the Rust way of the sqlc philosophy: the query is the source of truth, types come from the database.

To regenerate the cache after a query change: start a Postgres with the migrations applied, then from `server/`:

```
DATABASE_URL=postgres://... cargo sqlx prepare
```

## Running

```
# the service (layered config: file <- IAM_ env <- --set; see state.rs for every knob)
cargo run -p aioverload-iam-server -- --config iam.toml

# regenerate the committed contracts (CI mode)
cargo run -p aioverload-iam-server -- --write-contracts

# the admin CLI
cargo run -p aioverload-iam-cli -- --username admin --password ... principals-list
cargo run -p aioverload-iam-cli -- --username admin --password ... delegations-create \
    --agent-name my-bot --scopes events.sandbox
```

Day-one bootstrap: when no `org-admin` exists at boot, the service creates the human principal `admin` from `bootstrap.admin_password` (default documented in the config, change it in any real deployment). Token signing keys are config (`token.signing_key` / `token.signing_public_key`, base64); without them an ephemeral key is generated with a loud warning — tokens die with the process.

## Testing

Unit tests everywhere; the policy matrices run against the *committed* generated contracts; the API tests run real Postgres and NATS through testcontainers — sign-in, rate limiting, guard denials (including undeclared routes), admin flows with role revocation biting at the next decision, strictly-smaller delegation subsets, NATS credentials derived from scopes, command proofs bound to their caller, subject and payload (expiry, clamped ttl, unique jti, no inherited roles, nothing secret on the audit trail), and the full audit loop over the bus.

```
SQLX_OFFLINE=true cargo test --locked
```

## Telemetry and errors

Instrumented with the `tracing` re-exported by `aioverload-shared` (manual spans via `Instrument`; the libraries never install a subscriber — the server and CLI binaries call `aioverload_shared::init` at startup). Errors follow the shared convention: `SharedResult<T>` — plain `Box<dyn Error + Send + Sync>`, no anyhow/thiserror.

## Builds

MSRV: Rust **1.97.1** (per the org's ADR-0010). Edition 2024.

The workspace consumes its sibling crates `aioverload-shared` and `aioverload-events` as git dependencies (the `AIOverload-io` public remotes), so no side-by-side checkout layout is needed — cargo fetches them like any other dependencies.

Releases are automated by release-plz (git-only: git tags + GitHub Releases, no crates.io publishing); the crates are consumed as git dependencies, never from crates.io.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
