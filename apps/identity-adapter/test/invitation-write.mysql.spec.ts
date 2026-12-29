import { randomUUID } from "node:crypto";
import mysql from "mysql2/promise";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { InvitationIdentityRepository } from "../src/invitation-identity.repository.js";
import { mysqlServerKey } from "../src/mysql-server-key.js";

describe.skipIf(process.env.IDENTITY_TEST_MYSQL !== "1")("invitation write coordination", () => {
  let repository: InvitationIdentityRepository;
  let inviteCode: string;
  const input = () => ({
    inviteCode, quota: 3, remaining: 3, expiresAt: 2000000000, creatorLegacyUserId: 7,
    creatorName: "teacher", note: "fixture", legacyCreatedAt: 1700000000, source: "invitation-mysql-test"
  });

  beforeEach(() => {
    const { NODE_ENV, IDENTITY_DB_HOST: host, IDENTITY_DB_NAME: name } = process.env;
    if (NODE_ENV !== "test" || !["127.0.0.1", "localhost", "::1"].includes(host ?? "") || !name?.endsWith("_test")) {
      throw new Error("Invitation integration requires a local disposable test database");
    }
    repository = new InvitationIdentityRepository();
    inviteCode = "test-" + randomUUID();
  });

  afterEach(async () => {
    if (!repository) return;
    await repository.onModuleDestroy();
    const db = await mysql.createConnection({
      ...mysqlServerKey("IDENTITY_DB"), host: process.env.IDENTITY_DB_HOST,
      port: Number(process.env.IDENTITY_DB_PORT), database: process.env.IDENTITY_DB_NAME,
      user: process.env.IDENTITY_DB_USER, password: process.env.IDENTITY_DB_PASSWORD
    });
    try {
      await db.execute("DELETE FROM identity_invitations WHERE invite_code=? AND source='invitation-mysql-test'", [inviteCode]);
    } finally {
      await db.end();
    }
  });

  it("rolls back a Redis collision and allows a subsequent reservation", async () => {
    expect(await repository.create(input(), async () => false)).toBeNull();
    expect(await repository.findByCodes([inviteCode])).toEqual([]);
    const reservation = vi.fn().mockResolvedValue(true);
    expect(await repository.create(input(), reservation)).toMatchObject({ inviteCode, remaining: 3 });
    expect(reservation).toHaveBeenCalledOnce();
  });

  it("only one concurrent insert reaches Redis and the other writer sees a collision", async () => {
    const reservation = vi.fn().mockResolvedValue(true);
    const results = await Promise.all([repository.create(input(), reservation), repository.create(input(), reservation)]);
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(results.filter(row => row === null)).toHaveLength(1);
    expect(reservation).toHaveBeenCalledOnce();
    expect(await repository.findByCodes([inviteCode])).toHaveLength(1);
  });

  it("propagates an uncertain storage result without committing or retrying", async () => {
    const reserve = vi.fn().mockRejectedValue(new Error("connection lost"));
    await expect(repository.create(input(), reserve)).rejects.toThrow("connection lost");
    expect(reserve).toHaveBeenCalledOnce();
    expect(await repository.findByCodes([inviteCode])).toEqual([]);
  });
});
