import type {
  AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialRequestOptionsJSON,
  RegistrationResponseJSON,
  WebAuthnCredential,
} from "@simplewebauthn/server";

export type WebAuthnTransport =
  | "ble" | "cable" | "hybrid" | "internal" | "nfc" | "smart-card" | "usb";
export type ChallengePurpose = "registration" | "authentication";

export interface PendingChallenge {
  ceremonyId: string;
  challenge: string;
  purpose: ChallengePurpose;
  subjectId: string;
  expiresAt: number;
}

export interface ChallengeStore {
  put(challenge: PendingChallenge): Promise<void>;
  /** Must atomically retrieve and delete a challenge; concurrent replay must fail. */
  consume(ceremonyId: string): Promise<PendingChallenge | null>;
}

export interface PasskeyCredential {
  id: string;
  subjectId: string;
  publicKey: WebAuthnCredential["publicKey"];
  counter: number;
  transports: WebAuthnTransport[];
  deviceType: "singleDevice" | "multiDevice";
  backedUp: boolean;
  createdAt: string;
  lastUsedAt: string | null;
  status: "active" | "revoked";
}

export interface IdentityAuditEvent {
  eventType:
    | "passkey.registration.completed"
    | "passkey.authentication.completed"
    | "passkey.revoked";
  subjectId: string;
  credentialId: string;
  occurredAt: string;
  metadata: Record<string, string | number | boolean>;
}

/** Mutations and their audit records must be committed atomically. */
export interface IdentityRepository {
  listActiveCredentials(subjectId: string): Promise<PasskeyCredential[]>;
  findCredential(credentialId: string): Promise<PasskeyCredential | null>;
  registerCredential(credential: PasskeyCredential, event: IdentityAuditEvent): Promise<void>;
  updateCredentialCounter(
    credentialId: string,
    expectedCounter: number,
    counter: number,
    lastUsedAt: string,
    event: IdentityAuditEvent,
  ): Promise<void>;
  revokeCredential(
    subjectId: string,
    credentialId: string,
    event: IdentityAuditEvent,
  ): Promise<void>;
}

export interface RegistrationOptionsInput {
  rpName: string;
  rpID: string;
  subjectId: string;
  userName: string;
  displayName: string;
  challenge: string;
  excludeCredentials: Array<{ id: string; transports: WebAuthnTransport[] }>;
}

export interface AuthenticationOptionsInput {
  challenge: string;
  allowCredentials: Array<{ id: string; transports: WebAuthnTransport[] }>;
}

export interface RegistrationVerification {
  verified: boolean;
  credential?: WebAuthnCredential;
  deviceType?: "singleDevice" | "multiDevice";
  backedUp?: boolean;
  userVerified: boolean;
}

export interface AuthenticationVerification {
  verified: boolean;
  newCounter: number;
  userVerified: boolean;
}

export interface WebAuthnEngine {
  generateRegistrationOptions(input: RegistrationOptionsInput): Promise<PublicKeyCredentialCreationOptionsJSON>;
  verifyRegistrationResponse(input: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
  }): Promise<RegistrationVerification>;
  generateAuthenticationOptions(
    input: AuthenticationOptionsInput & { rpID: string },
  ): Promise<PublicKeyCredentialRequestOptionsJSON>;
  verifyAuthenticationResponse(input: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
    credential: PasskeyCredential;
  }): Promise<AuthenticationVerification>;
}

/** In-process proof after server verification; never a session or authorization grant. */
export interface VerifiedAuthentication {
  readonly kind: "prsl.verified-authentication";
  readonly subjectId: string;
  readonly credentialId: string;
  readonly authenticatedAt: string;
  readonly userVerified: true;
}

export class IdentitySecurityError extends Error {
  constructor(
    readonly code:
      | "INVALID_CONFIGURATION" | "INVALID_INPUT" | "CHALLENGE_NOT_FOUND"
      | "CHALLENGE_EXPIRED" | "CHALLENGE_PURPOSE_MISMATCH" | "SUBJECT_MISMATCH"
      | "CREDENTIAL_NOT_FOUND" | "CREDENTIAL_REVOKED"
      | "CREDENTIAL_ALREADY_REGISTERED" | "VERIFICATION_FAILED"
      | "USER_VERIFICATION_REQUIRED",
    message: string,
  ) {
    super(message);
    this.name = "IdentitySecurityError";
  }
}

export type RegistrationResponse = RegistrationResponseJSON;
export type AuthenticationResponse = AuthenticationResponseJSON;
