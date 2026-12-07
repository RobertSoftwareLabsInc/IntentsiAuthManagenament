import { describe, expect, it } from "vitest";
import type {
  AuthenticationOptionsInput,
  AuthenticationResponse,
  AuthenticationVerification,
  ChallengeStore,
  IdentityAuditEvent,
  IdentityRepository,
  PasskeyCredential,
  PendingChallenge,
  RegistrationOptionsInput,
  RegistrationResponse,
  RegistrationVerification,
  WebAuthnEngine,
} from "../packages/identity-core/src/contracts.js";
import { WebAuthnRelyingParty } from "../packages/identity-core/src/relying-party.js";

class MemoryChallengeStore implements ChallengeStore {
  private readonly values = new Map<string, PendingChallenge>();

  async put(value: PendingChallenge) {
    this.values.set(value.ceremonyId, value);
  }

  async consume(ceremonyId: string) {
    const value = this.values.get(ceremonyId) ?? null;
    this.values.delete(ceremonyId);
    return value;
  }
}

class MemoryIdentityRepository implements IdentityRepository {
  readonly credentials = new Map<string, PasskeyCredential>();
  readonly events: IdentityAuditEvent[] = [];

  async listActiveCredentials(subjectId: string) {
    return [...this.credentials.values()].filter(
      (credential) => credential.subjectId === subjectId && credential.status === "active",
    );
  }

  async findCredential(credentialId: string) {
    return this.credentials.get(credentialId) ?? null;
  }

  async registerCredential(credential: PasskeyCredential, event: IdentityAuditEvent) {
    this.credentials.set(credential.id, credential);
    this.events.push(event);
  }

  async updateCredentialCounter(
    credentialId: string,
    _expectedCounter: number,
    counter: number,
    lastUsedAt: string,
    event: IdentityAuditEvent,
  ) {
    const current = this.credentials.get(credentialId);
    if (!current) throw new Error("Missing credential");
    this.credentials.set(credentialId, { ...current, counter, lastUsedAt });
    this.events.push(event);
  }

  async revokeCredential(subjectId: string, credentialId: string, event: IdentityAuditEvent) {
    const current = this.credentials.get(credentialId);
    if (!current || current.subjectId !== subjectId) throw new Error("Missing credential");
    this.credentials.set(credentialId, { ...current, status: "revoked" });
    this.events.push(event);
  }
}

class FakeWebAuthnEngine implements WebAuthnEngine {
  registrationVerified = true;
  authenticationVerified = true;
  userVerified = true;

  async generateRegistrationOptions(_input: RegistrationOptionsInput) {
    return { challenge: "test-challenge" } as never;
  }

  async verifyRegistrationResponse(_input: {
    response: RegistrationResponse;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
  }): Promise<RegistrationVerification> {
    return {
      verified: this.registrationVerified,
      userVerified: this.userVerified,
      credential: this.registrationVerified
        ? {
            id: "credential-1",
            publicKey: new Uint8Array([1, 2, 3]),
            counter: 0,
            transports: ["internal"],
          }
        : undefined,
      deviceType: "multiDevice",
      backedUp: true,
    };
  }

  async generateAuthenticationOptions(_input: AuthenticationOptionsInput & { rpID: string }) {
    return { challenge: "test-challenge" } as never;
  }

  async verifyAuthenticationResponse(_input: {
    response: AuthenticationResponse;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
    credential: PasskeyCredential;
  }): Promise<AuthenticationVerification> {
    return {
      verified: this.authenticationVerified,
      newCounter: 2,
      userVerified: this.userVerified,
    };
  }
}

function createHarness() {
  let now = 1_800_000_000_000;
  const challenges = new MemoryChallengeStore();
  const identities = new MemoryIdentityRepository();
  const engine = new FakeWebAuthnEngine();
  const relyingParty = new WebAuthnRelyingParty(
    {
      rpName: "PRSL-AI",
      rpID: "example.com",
      origins: ["https://login.example.com"],
      challengeTtlMs: 60_000,
    },
    engine,
    challenges,
    identities,
    () => now,
  );
  return {
    relyingParty,
    identities,
    engine,
    advanceTime: (milliseconds: number) => { now += milliseconds; },
  };
}

const registrationResponse = { id: "credential-1" } as unknown as RegistrationResponse;
const authenticationResponse = { id: "credential-1" } as unknown as AuthenticationResponse;

describe("WebAuthnRelyingParty", () => {
  it("registers only after server-side verification and records an audit event", async () => {
    const h = createHarness();
    const start = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });

    const result = await h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: start.ceremonyId,
      response: registrationResponse,
    });

    expect(result.credentialId).toBe("credential-1");
    expect(h.identities.credentials.get("credential-1")?.subjectId).toBe("subject-1");
    expect(h.identities.events[0]?.eventType).toBe("passkey.registration.completed");
  });

  it("rejects registration when cryptographic verification fails", async () => {
    const h = createHarness();
    h.engine.registrationVerified = false;
    const start = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });

    await expect(h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: start.ceremonyId,
      response: registrationResponse,
    })).rejects.toMatchObject({ code: "VERIFICATION_FAILED" });
    expect(h.identities.credentials.size).toBe(0);
  });

  it("binds registration challenges to the initiating subject", async () => {
    const h = createHarness();
    const start = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });

    await expect(h.relyingParty.finishRegistration({
      subjectId: "subject-2",
      ceremonyId: start.ceremonyId,
      response: registrationResponse,
    })).rejects.toMatchObject({ code: "SUBJECT_MISMATCH" });
  });

  it("rejects a replayed challenge", async () => {
    const h = createHarness();
    const start = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    const request = {
      subjectId: "subject-1",
      ceremonyId: start.ceremonyId,
      response: registrationResponse,
    };

    await h.relyingParty.finishRegistration(request);
    await expect(h.relyingParty.finishRegistration(request))
      .rejects.toMatchObject({ code: "CHALLENGE_NOT_FOUND" });
  });

  it("returns verified identity evidence only after a valid assertion", async () => {
    const h = createHarness();
    const registration = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    await h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: registration.ceremonyId,
      response: registrationResponse,
    });

    const start = await h.relyingParty.startAuthentication({ subjectId: "subject-1" });
    const evidence = await h.relyingParty.finishAuthentication({
      ceremonyId: start.ceremonyId,
      response: authenticationResponse,
    });

    expect(evidence).toMatchObject({
      kind: "prsl.verified-authentication",
      subjectId: "subject-1",
      credentialId: "credential-1",
      userVerified: true,
    });
    expect(h.identities.credentials.get("credential-1")?.counter).toBe(2);
  });

  it("rejects authentication when user verification is absent", async () => {
    const h = createHarness();
    const registration = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    await h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: registration.ceremonyId,
      response: registrationResponse,
    });

    h.engine.userVerified = false;
    const start = await h.relyingParty.startAuthentication({ subjectId: "subject-1" });
    await expect(h.relyingParty.finishAuthentication({
      ceremonyId: start.ceremonyId,
      response: authenticationResponse,
    })).rejects.toMatchObject({ code: "USER_VERIFICATION_REQUIRED" });
  });

  it("rejects expired challenges", async () => {
    const h = createHarness();
    const start = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    h.advanceTime(60_001);

    await expect(h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: start.ceremonyId,
      response: registrationResponse,
    })).rejects.toMatchObject({ code: "CHALLENGE_EXPIRED" });
  });

  it("revokes credentials only for their authenticated owner", async () => {
    const h = createHarness();
    const registration = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    await h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: registration.ceremonyId,
      response: registrationResponse,
    });
    const authStart = await h.relyingParty.startAuthentication({ subjectId: "subject-1" });
    const actor = await h.relyingParty.finishAuthentication({
      ceremonyId: authStart.ceremonyId,
      response: authenticationResponse,
    });

    await expect(h.relyingParty.revokeCredential(
      { ...actor, subjectId: "subject-2" },
      "credential-1",
    )).rejects.toMatchObject({ code: "VERIFICATION_FAILED" });

    await h.relyingParty.revokeCredential(actor, "credential-1");
    expect(h.identities.credentials.get("credential-1")?.status).toBe("revoked");
    await expect(h.relyingParty.revokeCredential(actor, "credential-1"))
      .rejects.toMatchObject({ code: "VERIFICATION_FAILED" });
  });

  it("rejects stale authentication evidence for credential revocation", async () => {
    const h = createHarness();
    const registration = await h.relyingParty.startRegistration({
      subjectId: "subject-1",
      userName: "user@example.com",
      displayName: "User",
    });
    await h.relyingParty.finishRegistration({
      subjectId: "subject-1",
      ceremonyId: registration.ceremonyId,
      response: registrationResponse,
    });
    const authStart = await h.relyingParty.startAuthentication({ subjectId: "subject-1" });
    const actor = await h.relyingParty.finishAuthentication({
      ceremonyId: authStart.ceremonyId,
      response: authenticationResponse,
    });
    h.advanceTime(5 * 60_000 + 1);

    await expect(h.relyingParty.revokeCredential(actor, "credential-1"))
      .rejects.toMatchObject({ code: "VERIFICATION_FAILED" });
    expect(h.identities.credentials.get("credential-1")?.status).toBe("active");
  });
});
