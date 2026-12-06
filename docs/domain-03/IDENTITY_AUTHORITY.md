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

The challenge store's consume operation must atomically read and delete a ceremony. A database adapter must use a transaction or conditional delete to prevent concurrent replay.

Identity repository mutation methods must atomically persist the credential change and corresponding audit event. Production adapters must use database transactions and must not log challenge values, raw authenticator responses, private material, or session secrets.

No PostgreSQL adapter or migration is included in this initial PR. The interfaces are dependency-injected so persistence can be added without changing relying-party policy.

## Explicitly out of scope

- HTTP routes or a protected orchestration endpoint.
- Session or access-token issuance.
- Authorization grants or capability evaluation.
- Production PostgreSQL persistence and migrations.
- Recovery workflows and multi-factor fallback.
- Native iOS client integration.
- Direct runtime integration with agent.passkey.iauth.
- Production deployment configuration.

## Verification boundary

Unit tests use a fake WebAuthn engine to test relying-party orchestration, subject binding, challenge replay/expiry, user-verification enforcement, credential lifecycle, and audit calls. These tests do not replace cryptographic integration tests against real WebAuthn registration/assertion fixtures or browser/authenticator testing.
