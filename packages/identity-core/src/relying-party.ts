import { randomBytes, randomUUID } from "node:crypto";
import type {
  AuthenticationResponse,
  ChallengePurpose,
  ChallengeStore,
  IdentityAuditEvent,
  IdentityRepository,
  PasskeyCredential,
  RegistrationResponse,
  VerifiedAuthentication,
  WebAuthnEngine,
  WebAuthnTransport,
} from "./contracts.js";
import { IdentitySecurityError } from "./contracts.js";

export interface RelyingPartyConfig {
  rpName: string;
  rpID: string;
  origins: string[];
  challengeTtlMs?: number;
}

export interface StartRegistrationInput {
  subjectId: string;
  userName: string;
  displayName: string;
}

export interface FinishRegistrationInput {
  subjectId: string;
  ceremonyId: string;
  response: RegistrationResponse;
}

export interface StartAuthenticationInput {
  subjectId: string;
}

export interface FinishAuthenticationInput {
  ceremonyId: string;
  response: AuthenticationResponse;
}

function assertNonEmpty(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || !value.trim()) {
    throw new IdentitySecurityError("INVALID_INPUT", field + " is required.");
  }
}

function validateConfig(config: RelyingPartyConfig): void {
  if (!config.rpName.trim() || !config.rpID.trim() || config.origins.length === 0) {
    throw new IdentitySecurityError(
      "INVALID_CONFIGURATION",
      "RP name, RP ID, and at least one allowed origin are required.",
    );
  }

  for (const origin of config.origins) {
    let parsed: URL;
    try {
      parsed = new URL(origin);
    } catch {
      throw new IdentitySecurityError("INVALID_CONFIGURATION", "Invalid WebAuthn origin: " + origin);
    }

    if (
      parsed.origin !== origin ||
      (parsed.protocol !== "https:" && parsed.hostname !== "localhost")
    ) {
      throw new IdentitySecurityError(
        "INVALID_CONFIGURATION",
        "WebAuthn origins must be exact HTTPS origins (localhost is allowed for development).",
      );
    }

    const hostname = parsed.hostname.toLowerCase();
    const rpID = config.rpID.toLowerCase();
    if (hostname !== rpID && !hostname.endsWith("." + rpID)) {
      throw new IdentitySecurityError(
        "INVALID_CONFIGURATION",
        "Origin " + origin + " is outside RP ID " + config.rpID + ".",
      );
    }
  }
}

function toTransports(value: string[] | undefined): WebAuthnTransport[] {
  const allowed = new Set<WebAuthnTransport>([
    "ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb",
  ]);
  return (value ?? []).filter((item): item is WebAuthnTransport =>
    allowed.has(item as WebAuthnTransport),
  );
}

export class WebAuthnRelyingParty {
  private readonly challengeTtlMs: number;
  private readonly verifiedAuthentications = new WeakSet<object>();
  private readonly consumedRevocationEvidence = new WeakSet<object>();

  constructor(
    private readonly config: RelyingPartyConfig,
    private readonly engine: WebAuthnEngine,
    private readonly challenges: ChallengeStore,
    private readonly identities: IdentityRepository,
    private readonly now: () => number = Date.now,
  ) {
    validateConfig(config);
    this.challengeTtlMs = config.challengeTtlMs ?? 5 * 60_000;
    if (this.challengeTtlMs < 30_000 || this.challengeTtlMs > 10 * 60_000) {
      throw new IdentitySecurityError(
        "INVALID_CONFIGURATION",
        "Challenge TTL must be between 30 seconds and 10 minutes.",
      );
    }
  }

  async startRegistration(input: StartRegistrationInput) {
    assertNonEmpty(input.subjectId, "subjectId");
    if (Buffer.byteLength(input.subjectId, "utf8") > 64) {
      throw new IdentitySecurityError("INVALID_INPUT", "subjectId must be an opaque identifier of at most 64 UTF-8 bytes.");
    }
    assertNonEmpty(input.userName, "userName");
    assertNonEmpty(input.displayName, "displayName");

    const existing = await this.identities.listActiveCredentials(input.subjectId);
    const ceremonyId = randomUUID();
    const challenge = randomBytes(32).toString("base64url");
    const options = await this.engine.generateRegistrationOptions({
      rpName: this.config.rpName,
      rpID: this.config.rpID,
      subjectId: input.subjectId,
      userName: input.userName,
      displayName: input.displayName,
      challenge,
      excludeCredentials: existing.map((credential) => ({
        id: credential.id,
        transports: credential.transports,
      })),
    });

    await this.challenges.put({
      ceremonyId,
      challenge,
      purpose: "registration",
      subjectId: input.subjectId,
      expiresAt: this.now() + this.challengeTtlMs,
    });

    return { ceremonyId, options };
  }

  async finishRegistration(
    input: FinishRegistrationInput,
  ): Promise<{ credentialId: string }> {
    assertNonEmpty(input.subjectId, "subjectId");
    assertNonEmpty(input.ceremonyId, "ceremonyId");
    if (!input.response || typeof input.response !== "object") {
      throw new IdentitySecurityError("INVALID_INPUT", "A WebAuthn registration response is required.");
    }

    // Consume before verification so failed attempts cannot reuse a challenge.
    const pending = await this.consumeChallenge(
      input.ceremonyId,
      "registration",
      input.subjectId,
    );

    const result = await this.engine.verifyRegistrationResponse({
      response: input.response,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.config.origins,
      expectedRPID: this.config.rpID,
    });

    if (!result.verified || !result.credential) {
      throw new IdentitySecurityError("VERIFICATION_FAILED", "WebAuthn registration verification failed.");
    }
    if (!result.userVerified) {
      throw new IdentitySecurityError(
        "USER_VERIFICATION_REQUIRED",
        "The authenticator did not verify the user.",
      );
    }

    const credentialId = result.credential.id;
    if (await this.identities.findCredential(credentialId)) {
      throw new IdentitySecurityError(
        "CREDENTIAL_ALREADY_REGISTERED",
        "This credential is already registered.",
      );
    }

    const occurredAt = new Date(this.now()).toISOString();
    const credential: PasskeyCredential = {
      id: credentialId,
      subjectId: input.subjectId,
      publicKey: result.credential.publicKey,
      counter: result.credential.counter,
      transports: toTransports(result.credential.transports),
      deviceType: result.deviceType ?? "singleDevice",
      backedUp: result.backedUp ?? false,
      createdAt: occurredAt,
      lastUsedAt: null,
      status: "active",
    };

    const event: IdentityAuditEvent = {
      eventType: "passkey.registration.completed",
      subjectId: input.subjectId,
      credentialId,
      occurredAt,
      metadata: {
        userVerified: true,
        deviceType: credential.deviceType,
        backedUp: credential.backedUp,
      },
    };

    await this.identities.registerCredential(credential, event);
    return { credentialId };
  }

  async startAuthentication(input: StartAuthenticationInput) {
    assertNonEmpty(input.subjectId, "subjectId");
    const credentials = await this.identities.listActiveCredentials(input.subjectId);
    if (credentials.length === 0) {
      throw new IdentitySecurityError(
        "CREDENTIAL_NOT_FOUND",
        "No active passkeys are registered for this subject.",
      );
    }

    const ceremonyId = randomUUID();
    const challenge = randomBytes(32).toString("base64url");
    const options = await this.engine.generateAuthenticationOptions({
      rpID: this.config.rpID,
      challenge,
      allowCredentials: credentials.map((credential) => ({
        id: credential.id,
        transports: credential.transports,
      })),
    });

    await this.challenges.put({
      ceremonyId,
      challenge,
      purpose: "authentication",
      subjectId: input.subjectId,
      expiresAt: this.now() + this.challengeTtlMs,
    });

    return { ceremonyId, options };
  }

  async finishAuthentication(
    input: FinishAuthenticationInput,
  ): Promise<VerifiedAuthentication> {
    assertNonEmpty(input.ceremonyId, "ceremonyId");
    if (!input.response || typeof input.response !== "object") {
      throw new IdentitySecurityError("INVALID_INPUT", "A WebAuthn authentication response is required.");
    }
    const pending = await this.consumeChallenge(input.ceremonyId, "authentication");
    const credentialId = input.response.id;
    assertNonEmpty(credentialId, "response.id");

    const credential = await this.identities.findCredential(credentialId);
    if (!credential) {
      throw new IdentitySecurityError("CREDENTIAL_NOT_FOUND", "The presented passkey is not registered.");
    }
    if (credential.status !== "active") {
      throw new IdentitySecurityError("CREDENTIAL_REVOKED", "The presented passkey has been revoked.");
    }
    if (credential.subjectId !== pending.subjectId) {
      throw new IdentitySecurityError(
        "SUBJECT_MISMATCH",
        "The passkey does not belong to the subject bound to this ceremony.",
      );
    }

    const result = await this.engine.verifyAuthenticationResponse({
      response: input.response,
      expectedChallenge: pending.challenge,
      expectedOrigin: this.config.origins,
      expectedRPID: this.config.rpID,
      credential,
    });

    if (!result.verified) {
      throw new IdentitySecurityError("VERIFICATION_FAILED", "WebAuthn authentication verification failed.");
    }
    if (!result.userVerified) {
      throw new IdentitySecurityError(
        "USER_VERIFICATION_REQUIRED",
        "The authenticator did not verify the user.",
      );
    }

    const authenticatedAt = new Date(this.now()).toISOString();
    const event: IdentityAuditEvent = {
      eventType: "passkey.authentication.completed",
      subjectId: credential.subjectId,
      credentialId,
      occurredAt: authenticatedAt,
      metadata: { userVerified: true, counter: result.newCounter },
    };

    await this.identities.updateCredentialCounter(
      credentialId,
      credential.counter,
      result.newCounter,
      authenticatedAt,
      event,
    );

    const evidence: VerifiedAuthentication = Object.freeze({
      kind: "prsl.verified-authentication" as const,
      subjectId: credential.subjectId,
      credentialId,
      authenticatedAt,
      userVerified: true as const,
    });
    this.verifiedAuthentications.add(evidence);
    return evidence;
  }

  async revokeCredential(
    actor: VerifiedAuthentication,
    credentialId: string,
  ): Promise<void> {
    if (!this.verifiedAuthentications.has(actor) || this.consumedRevocationEvidence.has(actor)) {
      throw new IdentitySecurityError(
        "VERIFICATION_FAILED",
        "Credential revocation requires unused verified authentication evidence issued by this relying party instance.",
      );
    }
    const evidenceAge = this.now() - Date.parse(actor.authenticatedAt);
    if (!Number.isFinite(evidenceAge) || evidenceAge < 0 || evidenceAge > 5 * 60_000) {
      throw new IdentitySecurityError(
        "VERIFICATION_FAILED",
        "Credential revocation requires authentication evidence no older than five minutes.",
      );
    }
    this.consumedRevocationEvidence.add(actor);
    assertNonEmpty(actor.subjectId, "actor.subjectId");
    assertNonEmpty(credentialId, "credentialId");
    const credential = await this.identities.findCredential(credentialId);

    if (!credential || credential.subjectId !== actor.subjectId) {
      throw new IdentitySecurityError(
        "CREDENTIAL_NOT_FOUND",
        "The credential does not belong to the authenticated subject.",
      );
    }
    if (credential.status === "revoked") return;

    const occurredAt = new Date(this.now()).toISOString();
    await this.identities.revokeCredential(actor.subjectId, credentialId, {
      eventType: "passkey.revoked",
      subjectId: actor.subjectId,
      credentialId,
      occurredAt,
      metadata: { previousStatus: "active" },
    });
  }

  private async consumeChallenge(
    ceremonyId: string,
    purpose: ChallengePurpose,
    subjectId?: string,
  ) {
    const pending = await this.challenges.consume(ceremonyId);
    if (!pending) {
      throw new IdentitySecurityError(
        "CHALLENGE_NOT_FOUND",
        "The challenge is missing, expired, or has already been consumed.",
      );
    }
    if (pending.expiresAt <= this.now()) {
      throw new IdentitySecurityError("CHALLENGE_EXPIRED", "The challenge has expired.");
    }
    if (pending.purpose !== purpose) {
      throw new IdentitySecurityError(
        "CHALLENGE_PURPOSE_MISMATCH",
        "The challenge cannot be used for this ceremony.",
      );
    }
    if (subjectId && pending.subjectId !== subjectId) {
      throw new IdentitySecurityError(
        "SUBJECT_MISMATCH",
        "The challenge is bound to a different subject.",
      );
    }
    return pending;
  }
}
