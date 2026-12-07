# Domain 03 — Shared Identity Authority and WebAuthn Relying Party

## Purpose

IntentsiAuthManagement is the shared identity authority for PRSL-AI internal modules. This implementation slice establishes server-side WebAuthn registration and authentication orchestration while keeping protocol cryptography behind an independently replaceable engine adapter.

## Responsibility boundaries

- **IntentsiAuthManagement:** owns subject binding, credential lifecycle, challenge lifecycle, identity repository contracts, and verified-authentication evidence.
- **WebAuthn Relying Party:** creates registration/authentication options and validates authenticator responses on the server.
- **WebAuthn engine adapter:** delegates WebAuthn protocol cryptography to the pinned SimpleWebAuthn server package.
- **agent.passkey.iauth:** remains an independent cryptographic/authenticator adapter. It is not the identity authority and cannot issue PRSL sessions or grants.
- **Authorization Engine / Domain 01:** remains responsible for authorization decisions. A successful WebAuthn ceremony is not an authorization grant.
- **Guardian / Domain 12:** may validate resulting evidence and contracts; it does not replace identity verification.

## Trust guarantees in this slice

- Challenges are generated using Node's cryptographically secure random source.
- Challenges are bound to a ceremony, purpose, and subject.
- Challenge stores must implement atomic single-use consumption.
- Challenge expiry is checked by the relying party.
- RP ID and exact allowed origins are validated at construction.
- User verification is required for registration and authentication.
- Credential public keys and signature counters are stored as server-side metadata.
- Credential mutations and their audit events must be committed atomically by the persistence adapter.
- Credential revocation requires unused, subject-bound authentication evidence issued by the same relying-party instance and no older than five minutes.
- Authentication returns in-process verified evidence, not a session or access token.

## Persistence adapter contract

The PostgreSQL adapter implements both persistence ports using the existing `pg` dependency:

- `PostgresIdentityPersistence` implements `ChallengeStore` and `IdentityRepository`.
- Challenge consumption is a single `DELETE ... RETURNING` statement. Concurrent consumers cannot both retrieve the same row.
- Credential IDs are globally unique primary keys. Subject/status and audit lookup indexes support the relying-party access patterns.
- Registration, authenticator counter updates, and revocation run as transactions; each credential mutation and its audit event commit or roll back together.
- Authenticator counter updates use compare-and-swap against the previously verified counter and bind the update to the audited subject.
- Audit metadata is scalar-only, rejects sensitive authentication-material field names, and is stored in an append-only table protected by a database trigger.
- The migration is `migrations/0001_domain_03_identity_persistence.sql`. Apply it with the deployment's migration runner before constructing the adapter.
- Construct the adapter with an application-managed `pg.Pool`; pool lifecycle and secret management remain the host application's responsibility.

The adapter deliberately does not create sessions, tokens, authorization grants, or HTTP endpoints.

## Explicitly out of scope

- HTTP routes or a protected orchestration endpoint.
- Session or access-token issuance.
- Authorization grants or capability evaluation.
- Recovery workflows and multi-factor fallback.
- Native iOS client integration.
- Direct runtime integration with agent.passkey.iauth.
- Production deployment configuration.

## Verification boundary

Unit tests use a fake WebAuthn engine for relying-party orchestration and a mocked PostgreSQL pool/client for persistence transaction boundaries, challenge single-consumer behavior, counter compare-and-swap, and sensitive audit metadata rejection. These tests do not replace execution against a real PostgreSQL server, cryptographic integration tests against real WebAuthn registration/assertion fixtures, or browser/authenticator testing.
