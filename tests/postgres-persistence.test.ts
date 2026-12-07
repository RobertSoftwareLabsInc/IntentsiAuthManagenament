import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import type { IdentityAuditEvent, PasskeyCredential, PendingChallenge } from "../packages/identity-core/src/contracts.js";
import { PostgresIdentityPersistence } from "../packages/identity-core/src/postgres-persistence.js";

type QueryCall = { sql: string; values?: unknown[] };

class FakePool {
  readonly poolCalls: QueryCall[] = [];
  readonly clientCalls: QueryCall[] = [];
  readonly challenges = new Map<string, PendingChallenge>();
  failAuditInsert = false;
  counterUpdateRowCount = 1;

  async query(sql: string, values: unknown[] = []) {
    this.poolCalls.push({ sql, values });
    if (sql.includes("DELETE FROM identity_challenges")) {
      const id = String(values[0]);
      const challenge = this.challenges.get(id);
      this.challenges.delete(id);
      return {
        rows: challenge
          ? [{
              ceremony_id: challenge.ceremonyId,
              challenge: challenge.challenge,
              purpose: challenge.purpose,
              subject_id: challenge.subjectId,
              expires_at: new Date(challenge.expiresAt),
            }]
          : [],
        rowCount: challenge ? 1 : 0,
      };
    }
    return { rows: [], rowCount: 0 };
  }

  async connect() {
    return {
      query: async (sql: string, values: unknown[] = []) => {
        this.clientCalls.push({ sql, values });
        if (this.failAuditInsert && sql.includes("INSERT INTO identity_audit_events")) {
          throw new Error("simulated audit insert failure");
        }
        if (sql.includes("UPDATE identity_credentials")) {
          return { rows: this.counterUpdateRowCount ? [{ credential_id: values[0] }] : [], rowCount: this.counterUpdateRowCount };
        }
        return { rows: [], rowCount: 1 };
      },
      release: () => this.clientCalls.push({ sql: "RELEASE" }),
    };
  }
}

function makeCredential(): PasskeyCredential {
  return {
    id: "credential-1",
    subjectId: "subject-1",
    publicKey: new Uint8Array([1, 2, 3]),
    counter: 7,
    transports: ["internal"],
    deviceType: "multiDevice",
    backedUp: true,
    createdAt: "2026-12-07T00:00:00.000Z",
    lastUsedAt: null,
    status: "active",
  };
}

function makeEvent(
  eventType: IdentityAuditEvent["eventType"] = "passkey.registration.completed",
): IdentityAuditEvent {
  return {
    eventType,
    subjectId: "subject-1",
    credentialId: "credential-1",
    occurredAt: "2026-12-07T00:00:00.000Z",
    metadata: { userVerified: true, counter: 7 },
  };
}

describe("PostgresIdentityPersistence", () => {
  it("consumes a challenge with one atomic DELETE RETURNING operation", async () => {
    const pool = new FakePool();
    pool.challenges.set("ceremony-1", {
      ceremonyId: "ceremony-1",
      challenge: "opaque-challenge",
      purpose: "authentication",
      subjectId: "subject-1",
      expiresAt: Date.parse("2026-12-07T00:01:00.000Z"),
    });
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);

    const [first, replay] = await Promise.all([
      persistence.consume("ceremony-1"),
      persistence.consume("ceremony-1"),
    ]);

    expect([first, replay].filter(Boolean)).toHaveLength(1);
    expect(pool.poolCalls).toHaveLength(2);
    expect(pool.poolCalls.every((call) =>
      call.sql.includes("DELETE FROM identity_challenges") &&
      call.sql.includes("RETURNING ceremony_id"),
    )).toBe(true);
  });

  it("rolls back credential registration when the audit insert fails", async () => {
    const pool = new FakePool();
    pool.failAuditInsert = true;
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);

    await expect(persistence.registerCredential(makeCredential(), makeEvent()))
      .rejects.toThrow("simulated audit insert failure");

    const statements = pool.clientCalls.map((call) => call.sql);
    expect(statements).toContain("BEGIN");
    expect(statements.some((sql) => sql.includes("INSERT INTO identity_credentials"))).toBe(true);
    expect(statements.some((sql) => sql.includes("INSERT INTO identity_audit_events"))).toBe(true);
    expect(statements).toContain("ROLLBACK");
    expect(statements).not.toContain("COMMIT");
    expect(statements.at(-1)).toBe("RELEASE");
  });

  it("commits credential mutation and audit event in the same transaction", async () => {
    const pool = new FakePool();
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);

    await persistence.registerCredential(makeCredential(), makeEvent());

    const statements = pool.clientCalls.map((call) => call.sql);
    expect(statements.indexOf("BEGIN")).toBeLessThan(
      statements.findIndex((sql) => sql.includes("INSERT INTO identity_credentials")),
    );
    expect(statements.findIndex((sql) => sql.includes("INSERT INTO identity_credentials")))
      .toBeLessThan(statements.findIndex((sql) => sql.includes("INSERT INTO identity_audit_events")));
    expect(statements.indexOf("COMMIT")).toBeGreaterThan(
      statements.findIndex((sql) => sql.includes("INSERT INTO identity_audit_events")),
    );
  });

  it("uses compare-and-swap and subject binding for authenticator counters", async () => {
    const pool = new FakePool();
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);

    await persistence.updateCredentialCounter(
      "credential-1",
      7,
      8,
      "2026-12-07T00:00:01.000Z",
      makeEvent("passkey.authentication.completed"),
    );

    const update = pool.clientCalls.find((call) => call.sql.includes("UPDATE identity_credentials"));
    expect(update?.sql).toContain("counter = $2");
    expect(update?.sql).toContain("subject_id = $5");
    expect(update?.values).toEqual([
      "credential-1",
      7,
      8,
      new Date("2026-12-07T00:00:01.000Z"),
      "subject-1",
    ]);
  });

  it("does not write an audit event when the counter compare-and-swap loses a race", async () => {
    const pool = new FakePool();
    pool.counterUpdateRowCount = 0;
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);

    await expect(persistence.updateCredentialCounter(
      "credential-1",
      7,
      8,
      "2026-12-07T00:00:01.000Z",
      makeEvent("passkey.authentication.completed"),
    )).rejects.toThrow("changed concurrently");

    expect(pool.clientCalls.some((call) => call.sql.includes("INSERT INTO identity_audit_events"))).toBe(false);
    expect(pool.clientCalls.map((call) => call.sql)).toContain("ROLLBACK");
  });

  it("rejects sensitive fields in audit metadata", async () => {
    const pool = new FakePool();
    const persistence = new PostgresIdentityPersistence(pool as unknown as Pool);
    const event = makeEvent();
    event.metadata = { challenge: "must-not-be-stored" };

    await expect(persistence.registerCredential(makeCredential(), event))
      .rejects.toThrow("Sensitive authentication material");
    expect(pool.clientCalls).toHaveLength(0);
  });
});
