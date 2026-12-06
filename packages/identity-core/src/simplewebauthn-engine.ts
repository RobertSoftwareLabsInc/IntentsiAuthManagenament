import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type {
  AuthenticationOptionsInput,
  AuthenticationVerification,
  PasskeyCredential,
  RegistrationOptionsInput,
  RegistrationVerification,
  WebAuthnEngine,
} from "./contracts.js";

/**
 * Cryptographic WebAuthn adapter. It verifies browser responses on the trusted
 * server and has no authority to create sessions or grant application access.
 */
export class SimpleWebAuthnEngine implements WebAuthnEngine {
  constructor(
    private readonly rpName: string,
    private readonly rpID: string,
    private readonly timeoutMs = 60_000,
  ) {}

  async generateRegistrationOptions(input: RegistrationOptionsInput) {
    return generateRegistrationOptions({
      rpName: this.rpName,
      rpID: this.rpID,
      userID: new TextEncoder().encode(input.subjectId),
      userName: input.userName,
      userDisplayName: input.displayName,
      challenge: input.challenge,
      timeout: this.timeoutMs,
      attestationType: "none",
      excludeCredentials: input.excludeCredentials.map((credential) => ({
        id: credential.id,
        transports: credential.transports,
      })),
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "required",
      },
    });
  }

  async verifyRegistrationResponse(input: {
    response: RegistrationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
  }): Promise<RegistrationVerification> {
    const result = await verifyRegistrationResponse({
      response: input.response,
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.expectedOrigin,
      expectedRPID: input.expectedRPID,
      requireUserPresence: true,
      requireUserVerification: true,
    });

    if (!result.verified || !result.registrationInfo) {
      return { verified: false, userVerified: false };
    }

    return {
      verified: true,
      credential: result.registrationInfo.credential,
      deviceType: result.registrationInfo.credentialDeviceType,
      backedUp: result.registrationInfo.credentialBackedUp,
      userVerified: result.registrationInfo.userVerified,
    };
  }

  async generateAuthenticationOptions(
    input: AuthenticationOptionsInput & { rpID: string },
  ) {
    return generateAuthenticationOptions({
      rpID: input.rpID,
      challenge: input.challenge,
      timeout: this.timeoutMs,
      userVerification: "required",
      allowCredentials: input.allowCredentials.map((credential) => ({
        id: credential.id,
        transports: credential.transports,
      })),
    });
  }

  async verifyAuthenticationResponse(input: {
    response: AuthenticationResponseJSON;
    expectedChallenge: string;
    expectedOrigin: string[];
    expectedRPID: string;
    credential: PasskeyCredential;
  }): Promise<AuthenticationVerification> {
    const result = await verifyAuthenticationResponse({
      response: input.response,
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.expectedOrigin,
      expectedRPID: input.expectedRPID,
      credential: {
        id: input.credential.id,
        publicKey: input.credential.publicKey,
        counter: input.credential.counter,
        transports: input.credential.transports,
      },
      requireUserVerification: true,
    });

    if (!result.verified) {
      return {
        verified: false,
        newCounter: input.credential.counter,
        userVerified: false,
      };
    }

    return {
      verified: true,
      newCounter: result.authenticationInfo.newCounter,
      userVerified: result.authenticationInfo.userVerified,
    };
  }
}
