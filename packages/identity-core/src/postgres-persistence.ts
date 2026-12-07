import type { Pool, PoolClient, QueryResultRow } from "pg";
import type {
  ChallengeStore,
  IdentityAuditEvent,
  IdentityRepository,
  PasskeyCredential,
  PendingChallenge,
} from "./contracts.js";

interface ChallengeRow extends QueryResultRow {
  ceremony_id: string;
  challenge: string;
  purpose: PendingChallenge["purpose"];
  subject_id: string;
  expires_at: Date | string;
}

interface CredentialRow extends QueryResultRow {
  credential_id: string;
  subject_id: string;
  public_key: Buffer;
  counter: string | number;
  transports: string[];
  device_type: PasskeyCredential["deviceType"];
  backed_up: boolean;
  status: PasskeyCredential["status"];
  created_at: Date | string;
  last_used_at: Date | string | null;
}

const ALLOWED_TRANSPORTS = new Set([
  "ble", "cable", "hybrid", "internal", "nfc", "smart-card", "usb",
]);

const SENSITIVE_METADATA_KEY = /(challenge|response|public.?key|private|secret|token|biometric|assertion|attestation)/i;

function toIso(value: Date | string): string {
  const date = value instanceof Date ? value : new Date(value);
  if (!Number.isFinite(date.getTime())) throw new Error("Database returned an invalid timestamp.");
  return date.toISOString();
}

function toCredential(row: CredentialRow): PasskeyCredential {
  const counter = Number(row.counter);
  if (!Number.isSafeInteger(counter) || counter < 0) {
    throw new Error("Stored authenticator counter is outside the supported safe integer range.");
  }

  return {
    id: row.credential_id,
    subjectId: row.subject_id,
    publicKey: new Uint8Array(row.public_key),
    counter,
    transports: row.transports as PasskeyCredential["transports"],
    deviceType: row.device_type,
    backedUp: row.backed_up,
    createdAt: toIso(row.created_at),
    lastUsedAt: row.last_used_at === null ? null : toIso(row.last_used_at),
    status: row.status,
  };
}

function validateAuditEvent(event: IdentityAuditEvent): void {
  if (!event.subjectId.trim() || Buffer.byteLength(event.subjectId, "utf8") > 64) {
    throw new Error("Audit subjectId must contain 1 to 64 UTF-8 bytes.");
  }
  if (!event.credentialId.trim()) throw new Error("Audit credentialId is required.");
  if (!Number.isFinite(Date.parse(event.occurredAt))) {
    throw new Error("Audit occurredAt must be a valid ISO timestamp.");
  }

  for (const [key, value] of Object.entries(event.metadata)) {
    if (SENSITIVE_METADATA_KEY.test(key)) {
      throw new Error("Sensitive authentication material is not permitted in audit metadata.");
    }
    if (!["string", "number", "boolean"].includes(typeof value)) {
      throw new Error("Audit metadata values must be scalar.");
    }
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error("Audit metadata numbers must be finite.");
    }
  }
}

function assertMatchingEvent(
  event: IdentityAuditEvent,
  subjectId: string,
  credentialId: string,
  eventType: IdentityAuditEvent["eventType"],
): void {
  validateAuditEvent(event);
  if (
    event.subjectId !== subjectId ||
    event.credentialId !== credentialId ||
    event.eventType !== eventType
  ) {
    throw new Error("Credential mutation and audit event do not describe the same operation.");
  }
}

/**
 * PostgreSQL implementation for both challenge and identity repositories.
 *
 * Supply a Pool configured by the application. This class does not own or close it.
 * Challenge consumption is a single DELETE ... RETURNING statement; credential
 * mutations and their append-only audit events are committed in one transaction.
 */
export class PostgresIdentityPersistence implements ChallengeStore, IdentityRepository {
  constructor(private readonly pool: Pool) {}

  async put(challenge: PendingChallenge): Promise<void> {
    if (
      !challenge.ceremonyId.trim() ||
      !challenge.challenge.trim() ||
      !challenge.subjectId.trim() ||
      Buffer.byteLength(challenge.subjectId, "utf8") > 64 ||
      !Number.isFinite(challenge.expiresAt)
    ) {
      throw new Error("Invalid pending challenge.");
    }

    await this.pool.query(
      `INSERT INTO identity_challenges
        (ceremony_id, challenge, purpose, subject_id, expires_at)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        challenge.ceremonyId,
        challenge.challenge,
        challenge.purpose,
        challenge.subjectId,
        new Date(challenge.expiresAt),
      ],
    );
  }

  async consume(ceremonyId: string): Promise<PendingChallenge | null> {
    // PostgreSQL serializes concurrent deletes on the row; exactly one caller gets RETURNING data.
    const result = await this.pool.query<ChallengeRow>(
      `DELETE FROM identity_challenges
       WHERE ceremony_id = $1
       RETURNING ceremony_id, challenge, purpose, subject_id, expires_at`,
      [ceremonyId],
    );
    const row = result.rows[0];
    if (!row) return null;

    return {
      ceremonyId: row.ceremony_id,
      challenge: row.challenge,
      purpose: row.purpose,
      subjectId: row.subject_id,
      expiresAt: new Date(row.expires_at).getTime(),
    };
  }

  async listActiveCredentials(subjectId: string): Promise<PasskeyCredential[]> {
    const result = await this.pool.query<CredentialRow>(
      `SELECT credential_id, subject_id, public_key, counter, transports,
              device_type, backed_up, status, created_at, last_used_at
       FROM identity_credentials
       WHERE subject_id = $1 AND status = 'active'
       ORDER BY created_at ASC`,
      [subjectId],
    );
    return result.rows.map(toCredential);
  }

  async findCredential(credentialId: string): Promise<PasskeyCredential | null> {
    const result = await this.pool.query<CredentialRow>(
      `SELECT credential_id, subject_id, public_key, counter, transports,
              device_type, backed_up, status, created_at, last_used_at
       FROM identity_credentials
       WHERE credential_id = $1`,
      [credentialId],
    );
    return result.rows[0] ? toCredential(result.rows[0]) : null;
  }

  async registerCredential(
    credential: PasskeyCredential,
    event: IdentityAuditEvent,
  ): Promise<void> {
    assertMatchingEvent(
      event,
      credential.subjectId,
      credential.id,
      "passkey.registration.completed",
    );
    if (
      credential.publicKey.byteLength === 0 ||
      !Number.isSafeInteger(credential.counter) ||
      credential.counter < 0 ||
      credential.transports.some((transport) => !ALLOWED_TRANSPORTS.has(transport))
    ) {
      throw new Error("Credential contains invalid key, counter, or transport data.");
    }

    await this.inTransaction(async (client) => {
      await client.query(
        `INSERT INTO identity_credentials
          (credential_id, subject_id, public_key, counter, transports,
           device_type, backed_up, status, created_at, last_used_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, NULL)`,
        [
          credential.id,
          credential.subjectId,
          Buffer.from(credential.publicKey),
          credential.counter,
          credential.transports,
          credential.deviceType,
          credential.backedUp,
          new Date(credential.createdAt),
        ],
      );
      await this.insertAuditEvent(client, event);
    });
  }

  async updateCredentialCounter(
    credentialId: string,
    expectedCounter: number,
    counter: number,
    lastUsedAt: string,
    event: IdentityAuditEvent,
  ): Promise<void> {
    assertMatchingEvent(
      event,
      event.subjectId,
      credentialId,
      "passkey.authentication.completed",
    );
    if (
      !Number.isSafeInteger(expectedCounter) ||
      expectedCounter < 0 ||
      !Number.isSafeInteger(counter) ||
      counter < 0 ||
      !Number.isFinite(Date.parse(lastUsedAt))
    ) {
      throw new Error("Invalid authenticator counter update.");
    }

    await this.inTransaction(async (client) => {
      const result = await client.query(
        `UPDATE identity_credentials
         SET counter = $3, last_used_at = $4
         WHERE credential_id = $1 AND counter = $2 AND status = 'active'
           AND subject_id = $5
         RETURNING credential_id`,
        [credentialId, expectedCounter, counter, new Date(lastUsedAt), event.subjectId],
      );
      if (result.rowCount !== 1) {
        throw new Error("Credential is missing, revoked, or its authenticator counter changed concurrently.");
      }
      await this.insertAuditEvent(client, event);
    });
  }

  async revokeCredential(
    subjectId: string,
    credentialId: string,
    event: IdentityAuditEvent,
  ): Promise<void> {
    assertMatchingEvent(event, subjectId, credentialId, "passkey.revoked");

    await this.inTransaction(async (client) => {
      const result = await client.query(
        `UPDATE identity_credentials
         SET status = 'revoked'
         WHERE credential_id = $1 AND subject_id = $2 AND status = 'active'
         RETURNING credential_id`,
        [credentialId, subjectId],
      );
      if (result.rowCount !== 1) {
        throw new Error("Credential is missing, does not belong to the subject, or is already revoked.");
      }
      await this.insertAuditEvent(client, event);
    });
  }

  private async insertAuditEvent(
    client: PoolClient,
    event: IdentityAuditEvent,
  ): Promise<void> {
    await client.query(
      `INSERT INTO identity_audit_events
        (event_type, subject_id, credential_id, occurred_at, metadata)
       VALUES ($1, $2, $3, $4, $5::jsonb)`,
      [
        event.eventType,
        event.subjectId,
        event.credentialId,
        new Date(event.occurredAt),
        JSON.stringify(event.metadata),
      ],
    );
  }

  private async inTransaction<T>(operation: (client: PoolClient) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const result = await operation(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // Preserve the original mutation/audit failure.
      }
      throw error;
    } finally {
      client.release();
    }
  }
}
