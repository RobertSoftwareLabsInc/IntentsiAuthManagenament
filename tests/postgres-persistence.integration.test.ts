import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Pool } from "pg";
import type { IdentityAuditEvent, PasskeyCredential } from "../packages/identity-core/src/contracts.js";
import { PostgresIdentityPersistence } from "../packages/identity-core/src/postgres-persistence.js";

const databaseUrl = process.env.DATABASE_URL;
const suite = describe.skipIf(!databaseUrl);

suite("PostgresIdentityPersistence (PostgreSQL integration)", () => {
  let pool: Pool;
  let persistence: PostgresIdentityPersistence;

  beforeAll(async () => {
    pool = new Pool({ connectionString: databaseUrl });
    const migration = await readFile(
      new URL("../migrations/0001_domain_03_identity_persistence.sql", import.meta.url),
      "utf8",
    );
    await pool.query(migration);
    persistence = new PostgresIdentityPersistence(pool);
  });

  afterAll(async () => {
    await pool?.end();
  });

  function credential(id: string, subjectId: string): PasskeyCredential {
    return {
      id,
      subjectId,
      publicKey: new Uint8Array([1, 2, 3, 4]),
      counter: 7,
      transports: ["internal"],
      deviceType: "multiDevice",
      backedUp: true,
      createdAt: new Date().toISOString(),
      lastUsedAt: null,
      status: "active",
    };
  }

  function event(
    credentialId: string,
    subjectId: string,
    eventType: IdentityAuditEvent["eventType"],
    metadata: IdentityAuditEvent["metadata"] = { userVerified: true },
  ): IdentityAuditEvent {
    return {
      eventType,
      subjectId,
      credentialId,
      occurredAt: new Date().toISOString(),
      metadata,
    };
  }

  it("allows exactly one concurrent consumer for a challenge", async () => {
    const ceremonyId = randomUUID();
    await persistence.put({
      ceremonyId,
      challenge: randomUUID(),
      purpose: "authentication",
      subjectId: randomUUID(),
      expiresAt: Date.now() + 60_000,
    });

    const results = await Promise.all([
      persistence.consume(ceremonyId),
      persistence.consume(ceremonyId),
    ]);

    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await persistence.consume(ceremonyId)).toBeNull();
  });

  it("enforces global credential uniqueness and atomically records registration audit", async () => {
    const id = randomUUID();
    const subjectId = randomUUID();
    const value = credential(id, subjectId);
    const registrationEvent = event(id, subjectId, "passkey.registration.completed");

    await persistence.registerCredential(value, registrationEvent);
    await expect(persistence.registerCredential(value, registrationEvent)).rejects.toBeDefined();

    const counts = await pool.query(
      `SELECT
         (SELECT COUNT(*)::int FROM identity_credentials WHERE credential_id = $1) AS credentials,
         (SELECT COUNT(*)::int FROM identity_audit_events WHERE credential_id = $1) AS events`,
      [id],
    );
    expect(counts.rows[0]).toEqual({ credentials: 1, events: 1 });
  });

  it("commits only one concurrent authenticator counter update and its audit", async () => {
    const id = randomUUID();
    const subjectId = randomUUID();
    await persistence.registerCredential(
      credential(id, subjectId),
      event(id, subjectId, "passkey.registration.completed"),
    );

    const updates = await Promise.allSettled([
      persistence.updateCredentialCounter(
        id, 7, 8, new Date().toISOString(),
        event(id, subjectId, "passkey.authentication.completed", { counter: 8 }),
      ),
      persistence.updateCredentialCounter(
        id, 7, 9, new Date().toISOString(),
        event(id, subjectId, "passkey.authentication.completed", { counter: 9 }),
      ),
    ]);

    expect(updates.filter((result) => result.status === "fulfilled")).toHaveLength(1);
    expect(updates.filter((result) => result.status === "rejected")).toHaveLength(1);

    const result = await pool.query(
      `SELECT c.counter,
              (SELECT COUNT(*)::int FROM identity_audit_events a
               WHERE a.credential_id = c.credential_id
                 AND a.event_type = 'passkey.authentication.completed') AS authentication_events
       FROM identity_credentials c WHERE c.credential_id = $1`,
      [id],
    );
    expect([8, 9]).toContain(Number(result.rows[0].counter));
    expect(result.rows[0].authentication_events).toBe(1);
  });

  it("rolls back a credential insert if its audit insert fails", async () => {
    const id = "rollback-" + randomUUID();
    const subjectId = randomUUID();

    await pool.query(`
      CREATE OR REPLACE FUNCTION test_reject_identity_audit_insert()
      RETURNS TRIGGER LANGUAGE plpgsql AS $$
      BEGIN
        IF NEW.credential_id = '${id}' THEN
          RAISE EXCEPTION 'simulated audit sink failure';
        END IF;
        RETURN NEW;
      END;
      $$;
      DROP TRIGGER IF EXISTS test_reject_identity_audit_insert ON identity_audit_events;
      CREATE TRIGGER test_reject_identity_audit_insert
        BEFORE INSERT ON identity_audit_events
        FOR EACH ROW EXECUTE FUNCTION test_reject_identity_audit_insert();
    `);

    try {
      await expect(persistence.registerCredential(
        credential(id, subjectId),
        event(id, subjectId, "passkey.registration.completed"),
      )).rejects.toThrow("simulated audit sink failure");

      const result = await pool.query(
        "SELECT COUNT(*)::int AS count FROM identity_credentials WHERE credential_id = $1",
        [id],
      );
      expect(result.rows[0].count).toBe(0);
    } finally {
      await pool.query("DROP TRIGGER IF EXISTS test_reject_identity_audit_insert ON identity_audit_events");
      await pool.query("DROP FUNCTION IF EXISTS test_reject_identity_audit_insert()");
    }
  });

  it("protects audit rows against update and deletion", async () => {
    const id = randomUUID();
    const subjectId = randomUUID();
    await persistence.registerCredential(
      credential(id, subjectId),
      event(id, subjectId, "passkey.registration.completed"),
    );

    await expect(pool.query(
      "UPDATE identity_audit_events SET metadata = '{}'::jsonb WHERE credential_id = $1",
      [id],
    )).rejects.toThrow("append-only");
    await expect(pool.query(
      "DELETE FROM identity_audit_events WHERE credential_id = $1",
      [id],
    )).rejects.toThrow("append-only");
  });
});
