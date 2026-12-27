import { createHash } from "node:crypto";
import mysql from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { AccountRegistrationRepository } from "../src/account-registration.repository.js";
import { mysqlServerKey } from "../src/mysql-server-key.js";

const digest = (value: string) => createHash("sha256").update(value).digest("hex");

describe.runIf(process.env.IDENTITY_SHARED_COMMANDS_MYSQL === "1")("trial registration on MySQL", () => {
  it("distinguishes unclaimed scans from older ownership across mixed collations", async () => {
    const port = Number(process.env.IDENTITY_DB_PORT);
    const password = process.env.IDENTITY_DB_PASSWORD;
    if (process.env.NODE_ENV === "production" || !password || !Number.isInteger(port) || port <= 0 || port > 65535) {
      throw new Error("Explicit disposable loopback MySQL credentials required");
    }
    // Use one session with temporary tables only. The actual database is always the CI test schema.
    const db = await mysql.createConnection({ ...mysqlServerKey("IDENTITY_DB"), host: "127.0.0.1", port,
      user: process.env.IDENTITY_DB_USER || "root", password, database: "xrugc_identity_test" });
    try {
      await db.query("CREATE TEMPORARY TABLE wechat (id INT PRIMARY KEY, openid VARCHAR(128), unionid VARCHAR(128), user_id INT) CHARACTER SET utf8mb3");
      await db.query("CREATE TEMPORARY TABLE wx (wx_openid VARCHAR(128) COLLATE utf8mb4_bin, user_id INT)");
      await db.query("CREATE TEMPORARY TABLE user (id INT AUTO_INCREMENT PRIMARY KEY, username VARCHAR(255) UNIQUE, auth_key VARCHAR(32)," +
        "password_hash VARCHAR(255), email VARCHAR(255), status INT, created_at INT, updated_at INT, wx_openid VARCHAR(128))");
      await db.query("CREATE TEMPORARY TABLE user_info (user_id INT PRIMARY KEY)");
      await db.query("CREATE TEMPORARY TABLE user_organization (user_id INT)");
      await db.query("CREATE TEMPORARY TABLE auth_assignment (user_id VARCHAR(64), item_name VARCHAR(64), created_at INT)");
      await db.query("CREATE TEMPORARY TABLE wechat_mini_dev_binding (user_id INT PRIMARY KEY, subject_hash CHAR(64) UNIQUE, union_hash CHAR(64) UNIQUE)");

      vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "access");
      vi.stubEnv("LEGACY_DB_NAME", "bujiaban_development");
      vi.stubEnv("LEGACY_WRITE_DB_NAME", "bujiaban_development");
      vi.stubEnv("LEGACY_WRITE_DB_HOST", "127.0.0.1");
      vi.stubEnv("LEGACY_WRITE_DB_USER", "fixture");
      const session = Object.assign(db, { release: () => {} });
      vi.spyOn(mysql, "createPool").mockReturnValueOnce({ getConnection: async () => session } as never);
      const registration = new AccountRegistrationRepository();
      const candidate = "Trial-Union-1940-Mixed";
      const input = { username: "fixture", password: "Local-Test!762",
        subjectHash: digest("fixture"), unionHash: digest(candidate.toLowerCase()), unionExactHash: digest(candidate) };
      const blocked = () => expect(registration.registerMiniDev(input)).rejects.toMatchObject({ status: 409 });
      await db.execute("INSERT INTO wechat VALUES (1,'Official-Mixed',?,NULL)", [candidate.toLowerCase()]);
      await blocked();
      await db.execute("UPDATE wechat SET unionid = ?", [candidate + " "]);
      await blocked();
      await db.execute("UPDATE wechat SET unionid = ?", [candidate]);
      await db.query("INSERT INTO wx VALUES ('official-MIXED ',8)");
      await blocked();
      await db.query("UPDATE wx SET user_id=NULL");
      await db.query("INSERT INTO user (username,wx_openid) VALUES ('old','official-mixed')");
      await blocked();
      await db.query("UPDATE user SET wx_openid=NULL");
      expect((await db.query("SELECT username FROM user"))[0]).toEqual([{ username: "old" }]);
      const user = await registration.registerMiniDev(input);
      expect((await db.query("SELECT * FROM wechat"))[0]).toEqual([{ id: 1, openid: "Official-Mixed", unionid: candidate, user_id: null }]);
      expect((await db.query("SELECT user_id FROM wechat_mini_dev_binding"))[0]).toEqual([{ user_id: user.id }]);
      await blocked();

      const second = "Second-Union-1940-Mixed";
      const next = { ...input, username: "second", subjectHash: digest("second"),
        unionHash: digest(second.toLowerCase()), unionExactHash: digest(second) };
      await db.execute("INSERT INTO wechat VALUES (2,'Other-Mixed',?,NULL)", [second]);
      // Use archived rows only as fixtures: the guard must continue to deny
      // claimed identities with no dependency on the old table name.
      await db.query("CREATE TEMPORARY TABLE wechat_dev_owner_guard (user_id INT, exact_open_hash CHAR(64), " +
        "open_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL, INDEX (open_hash)) ENGINE=InnoDB");
      await db.execute("INSERT INTO wechat_dev_owner_guard VALUES (8,?,?)",
        [digest("OTHER-mixed"),digest("other-mixed")]);
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 409 });
      await db.query("ALTER TABLE wx RENAME TO archived_wx_fixture");
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 409 });
      await db.query("ALTER TABLE wechat_dev_owner_guard RENAME TO offline_guard_fixture");
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 503 });
      await db.query("ALTER TABLE offline_guard_fixture RENAME TO wechat_dev_owner_guard");
      expect((await db.query("SELECT user_id FROM wechat_mini_dev_binding"))[0]).toEqual([{ user_id: user.id }]);
      await db.execute("UPDATE wechat_dev_owner_guard SET open_hash=?, exact_open_hash=?", [digest("unrelated"),digest("unrelated")]);
      await db.query("UPDATE user SET wx_openid='other-mixed' WHERE username='old'");
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 409 });
      await db.query("UPDATE user SET wx_openid=NULL");
      await db.query("CREATE TEMPORARY TABLE auth_identities (openid VARCHAR(128), unionid VARCHAR(128))");
      await db.execute("INSERT INTO auth_identities VALUES ('other',?)", [second.toUpperCase()]);
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 409 });
      await db.query("UPDATE auth_identities SET openid='other-mixed', unionid=NULL");
      await expect(registration.registerMiniDev(next)).rejects.toMatchObject({ status: 409 });
      await db.query("UPDATE auth_identities SET openid='unrelated'");
      await expect(registration.registerMiniDev(next)).resolves.toMatchObject({ username: "second" });
    } finally {
      vi.restoreAllMocks();
      vi.unstubAllEnvs();
      await db.end();
    }
  });
});
