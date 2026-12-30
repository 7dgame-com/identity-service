import { mysqlServerKey } from "../src/mysql-server-key.js";
import mysql, { type Pool, type PoolConnection, type RowDataPacket } from "mysql2/promise";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { AccountRegistrationRepository } from "../src/account-registration.repository.js";
import { managedUserOrder } from "../src/managed-user-list.js";
import { LegacyIdentityReader } from "../src/legacy-identity.reader.js";
import { directRoles, directRolesByUser } from "../src/legacy-role-assignments.js";
import { executeSharedCommand, authorizeSharedPermission } from "../src/shared-user-commands.js";
import { verifyLegacyPassword } from "../src/legacy-password.js";

// Create a new database only. A pre-existing database is never reused or dropped.
// The dedicated switch keeps this suite separate from existing CI MySQL schemas.
describe.runIf(process.env.IDENTITY_SHARED_COMMANDS_MYSQL === "1")("shared identity commands on MySQL", () => {
  let pool: Pool;
  let conn: PoolConnection;
  let created = false;
  const password = "A-yellow?b7%1";
  const plugin = "v1/plugin-user/";
  const command = (action: string, actorId: number, body: Record<string, unknown>, params: Record<string, string> = {}, device = false) =>
    executeSharedCommand(conn, { action, actorId, body, params, device });

  async function read(sql: string, params: number[] = []) {
    return (await conn.query<RowDataPacket[]>(sql, params))[0];
  }

  beforeAll(async () => {
    const port = Number(process.env.IDENTITY_DB_PORT ?? 3306);
    if (process.env.NODE_ENV === "production" || !process.env.IDENTITY_DB_PASSWORD || !Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Disposable MySQL on loopback required");
    }
    pool = mysql.createPool({
      ...mysqlServerKey("IDENTITY_DB"),
      host: "127.0.0.1", port, user: process.env.IDENTITY_DB_USER ?? "root", password: process.env.IDENTITY_DB_PASSWORD
    });
    const setup = await pool.getConnection();
    try {
      await setup.query("CREATE DATABASE shared_commands_test CHARACTER SET utf8mb4");
      created = true;
      await setup.query("USE shared_commands_test");
      const ddl = [
        `CREATE TABLE user (id INT PRIMARY KEY AUTO_INCREMENT,username VARCHAR(100) UNIQUE,nickname VARCHAR(255),
          status INT DEFAULT 10, email VARCHAR(255) UNIQUE,email_verified_at INT,password_hash VARCHAR(255),auth_key VARCHAR(32),
          created_at INT DEFAULT 1, updated_at INT DEFAULT 1)`,
        "CREATE TABLE file (id INT PRIMARY KEY,md5 VARCHAR(100),type VARCHAR(50), url VARCHAR(120),filename VARCHAR(100),size INT,`key` VARCHAR(80)," +
          "user_id INT NOT NULL, FOREIGN KEY (user_id) REFERENCES user(id) ON DELETE CASCADE)",
        ...["verse", "meta", "resource", "phototype"].map(table =>
          "CREATE TABLE " + table + " (id INT PRIMARY KEY, author_id INT NOT NULL, updater_id INT, image_id INT, " +
          "FOREIGN KEY (image_id) REFERENCES file(id) ON DELETE CASCADE, " +
          "FOREIGN KEY (author_id) REFERENCES user(id) ON DELETE CASCADE, FOREIGN KEY (updater_id) REFERENCES user(id) ON DELETE CASCADE)"),
        "ALTER TABLE resource ADD file_id INT, ADD FOREIGN KEY (file_id) REFERENCES file(id) ON DELETE CASCADE",
        ...["edu_class", "edu_school", "`group`"].map(table =>
          "CREATE TABLE " + table + " (id INT PRIMARY KEY, user_id INT, image_id INT, " +
          "FOREIGN KEY (image_id) REFERENCES file(id) ON DELETE CASCADE)"),
        "ALTER TABLE edu_school ADD principal_id INT, ADD FOREIGN KEY (principal_id) REFERENCES user(id) ON DELETE CASCADE",
        "CREATE TABLE space (id INT PRIMARY KEY, user_id INT, image_id INT, file_id INT, mesh_id INT NOT NULL, " +
          "FOREIGN KEY (mesh_id) REFERENCES file(id) ON DELETE CASCADE, FOREIGN KEY (file_id) REFERENCES file(id) ON DELETE SET NULL, " +
          "FOREIGN KEY (image_id) REFERENCES file(id) ON DELETE SET NULL)",
        "CREATE TABLE snapshot (id INT PRIMARY KEY, verse_id INT NOT NULL, created_by INT, " +
          "FOREIGN KEY (verse_id) REFERENCES verse(id) ON DELETE CASCADE, FOREIGN KEY (created_by) REFERENCES user(id) ON DELETE CASCADE)",
        `CREATE TABLE user_info (id INT PRIMARY KEY AUTO_INCREMENT,user_id INT,info JSON,avatar_id INT,
          gold INT DEFAULT 0,points INT DEFAULT 0,FOREIGN KEY (user_id) REFERENCES user(id) ON DELETE CASCADE,
          FOREIGN KEY (avatar_id) REFERENCES file(id) ON DELETE CASCADE)`,
        "CREATE TABLE auth_item(name VARCHAR(100) PRIMARY KEY,type INT,description TEXT,rule_name VARCHAR(100))",
        "CREATE TABLE auth_rule(name VARCHAR(100) PRIMARY KEY,data BLOB)",
        "CREATE TABLE auth_item_child(parent VARCHAR(100),child VARCHAR(100),PRIMARY KEY(parent,child))",
        // Exercise a text ID collation different from mysql2's connection default.
        "CREATE TABLE auth_assignment(item_name VARCHAR(100),user_id VARCHAR(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci,created_at INT, PRIMARY KEY (item_name,user_id))",
        "CREATE TABLE organization(id INT PRIMARY KEY AUTO_INCREMENT, title VARCHAR(255), name VARCHAR(64) UNIQUE, created_at INT,updated_at INT)",
        `CREATE TABLE user_organization(user_id INT,organization_id INT,PRIMARY KEY(user_id,organization_id),
          FOREIGN KEY(user_id) REFERENCES user(id) ON DELETE CASCADE,FOREIGN KEY(organization_id) REFERENCES organization(id))`,
        "CREATE TABLE work(id INT PRIMARY KEY,author_id INT,FOREIGN KEY(author_id) REFERENCES user(id) ON DELETE CASCADE)"
      ];
      for (const sql of ddl) await setup.query(sql);
      await setup.query(`INSERT INTO user(id,username) VALUES (1,'owner'),(2,'admin'),(3,'manager'),(4,'learner'),(5,'external'),(6,'daisy')`);
      await setup.query("INSERT INTO user_info(user_id,gold,points) VALUES (4,11,9)");
      for (const id of [107, 106, 105, 104, 103, 102, 101]) {
        await setup.execute("INSERT INTO user_info(id,user_id,info,gold,points) VALUES (?,6,?,?,?)",
          [id, JSON.stringify({ original: id }), id, id]);
      }
      await setup.query("INSERT INTO file(id,user_id,url) VALUES (8,3,'avatar')");
      await setup.query("INSERT INTO work VALUES (1,4),(2,5)");
      await setup.query("INSERT INTO organization(id,title,name) VALUES(1,'A','alpha'),(2,'B','beta')");
      await setup.query("INSERT INTO user_organization VALUES (3,1),(4,1),(5,2),(6,1)");
      await setup.query("INSERT INTO auth_item(name,type) VALUES ('user',1),('admin',1),('manager',1),('root',1),('extra',2),('/*',2)");
      await setup.query(`INSERT INTO auth_assignment(user_id,item_name) VALUES ('1','root'),('2','admin'),('3','manager'),
        ('4','user'),('4','extra'),('5','user'),('6','user')`);
      await setup.query("INSERT INTO auth_item_child VALUES ('admin','/*'),('root','admin')");
      for (const name of ["user-management.create-user","user-management.update-user","user-management.delete-user",
        "user-management.change-role","organization.create","organization.update","organization.bind-user"]) {
        await setup.query("INSERT INTO auth_item(name,type) VALUES (?,2)", [name]);
        await setup.query("INSERT INTO auth_item_child VALUES ('admin',?)", [name]);
      }
    } finally { setup.release(); }
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
    for (const prefix of ["LEGACY_DB", "LEGACY_WRITE_DB"]) {
      vi.stubEnv(prefix + "_HOST", "127.0.0.1");
      vi.stubEnv(prefix + "_PORT", String(port));
      vi.stubEnv(prefix + "_NAME", "shared_commands_test");
      vi.stubEnv(prefix + "_USER", process.env.IDENTITY_DB_USER ?? "root");
      vi.stubEnv(prefix + "_PASSWORD", process.env.IDENTITY_DB_PASSWORD);
    }
  });

  beforeEach(async () => {
    conn = await pool.getConnection();
    await conn.query("USE shared_commands_test");
    await conn.beginTransaction();
  });
  afterEach(async () => {
    if (conn) {
      await conn.rollback();
      conn.release();
    }
  });
  afterAll(async () => {
    try { if (created) await pool.query("DROP DATABASE shared_commands_test"); }
    finally { vi.unstubAllEnvs(); await pool?.end(); }
  });

  it("ranks only the matching text identity and real roles in shared management reads", async () => {
    const order = managedUserOrder({ page: 1, pageSize: 6, sort: "roles", order: "desc" }, "legacy");
    const ids = async () => (await read("SELECT u.id FROM user u WHERE u.id BETWEEN 1 AND 6 ORDER BY " + order)).map(row => row.id);
    await conn.query("INSERT INTO auth_assignment(user_id,item_name) VALUES ('04','root'),('5e0','admin')");
    expect(await ids()).toEqual([1, 2, 3, 6, 5, 4]);
    await conn.query("UPDATE auth_item SET type=2 WHERE name='manager'");
    expect(await ids()).toEqual([1, 2, 6, 5, 4, 3]);
  });

  it("reads organization candidates across collations using the same role membership as the user list", async () => {
    const reader = new LegacyIdentityReader();
    try {
      const { users } = await reader.readOrganizationCandidateSourceSnapshot();
      expect(users.map(({ id, roles, organizations }) => [id, roles, organizations.map(org => org.id)])).toEqual([
        [1, ["root"], []], [2, ["admin"], []], [3, ["manager"], [1]],
        [4, ["user"], [1]], [5, ["user"], [2]], [6, ["user"], [1]]
      ]);
    } finally { await reader.onModuleDestroy(); }
  });

  it("prevents deletion of an avatar owner until the profile write commits", async () => {
    expect((await command("v1/user/update", 4, { avatar_id: 8 })).status).toBe(200);
    const other = await pool.getConnection();
    try {
      await other.query("USE shared_commands_test");
      await other.beginTransaction();
      await expect(other.query("SELECT id FROM user WHERE id=3 FOR UPDATE NOWAIT")).rejects.toMatchObject({ errno: 3572 });
      const [unrelated] = await other.query("SELECT id FROM user WHERE id=5 FOR UPDATE NOWAIT");
      expect(unrelated).toEqual([{ id: 5 }]);
    } finally {
      await other.rollback();
      other.release();
    }
  });

  it("A01 updates only the caller, preserves balances and creates no duplicate profile", async () => {
    expect((await command("v1/user/update", 4, { avatar_id: 80 })).status).toBe(400);
    const response = await command("v1/user/update", 4, { nickname: "New", info: { x: 2 }, avatar_id: 8 }, { id: "5" });
    expect(response).toMatchObject({ status: 200, body: { data: { id: 4, userInfo: { gold: 11, points: 9, info: { x: 2 }, avatar: { id: 8 } } } } });
    expect((await command("v1/user/update", 4, { info: null })).status).toBe(200);
    expect(await read("SELECT gold,points,info,avatar_id FROM user_info WHERE user_id=4")).toEqual([{ gold: 11, points: 9, info: null, avatar_id: 8 }]);
    expect(await read("SELECT nickname FROM user WHERE id=5")).toEqual([{ nickname: null }]);
    expect((await command("v1/auth/touch", 5, { id: 6 })).status).toBe(403);
    for (let i = 0; i < 2; i++) expect((await command("v1/auth/touch", 5, { id: 5 })).status).toBe(200);
    expect(await read("SELECT user_id FROM user_info WHERE user_id=5")).toHaveLength(1);
  });

  it("saves JSON strings with apostrophes without changing the object or array shape", async () => {
    const info = { name: "O'Reilly", list: ["one','two"], text: "x','other':'y" };
    const response = await command("v1/user/update", 4, { info: JSON.stringify(info) });
    expect(response).toMatchObject({ status: 200, body: { data: { userInfo: { info } } } });
    const [stored] = await read("SELECT info FROM user_info WHERE user_id=4");
    expect(typeof stored.info === "string" ? JSON.parse(stored.info) : stored.info).toEqual(info);
  });

  it("rejects invalid JSON storage values before changing any profile fields", async () => {
    const before = await read("SELECT nickname,updated_at FROM user WHERE id=4");
    const profiles = await read("SELECT * FROM user_info WHERE user_id=4");
    let nested: unknown = "ok";
    for (let depth = 0; depth < 101; depth++) nested = [nested];
    for (const info of [{ x: "\uD800" }, [{ ["\uDFFF"]: 1 }], { ["x".repeat(65536)]: 2 }, nested, {"n": Infinity}, '{"n":1e400}']) {
      const response = await command("v1/user/update", 4, { info, nickname: "pending" });
      expect(response).toMatchObject({ status: 400, body: { message: "用户资料无效" } });
    }
    expect(await read("SELECT nickname,updated_at FROM user WHERE id=4")).toEqual(before);
    expect(await read("SELECT * FROM user_info WHERE user_id=4")).toEqual(profiles);
  });

  it("checks nickname storage after authorization, before changing account and profile fields", async () => {
    const invalid = "🚲".repeat(256);
    expect(await command(plugin + "update-user", 4, { id: 5, nickname: invalid })).toMatchObject({ status: 403 });
    expect(await command(plugin + "update-user", 2, { id: 5, nickname: invalid }, {}, true)).toMatchObject({ status: 403 });
    for (const nickname of [invalid, "a\ud800b", "\udc00"]) {
      expect(await command("v1/user/update", 4, { nickname, avatar_id: 8 })).toMatchObject({
        status: 400, body: { message: "用户资料无效" }
      });
      expect(await command("v1/person/update", 2, { nickname }, { id: "4" })).toMatchObject({
        status: 400, body: { message: "用户资料无效" }
      });
      expect(await command(plugin + "update-user", 2, { id: 4, nickname, status: 0 })).toMatchObject({
        status: 400, body: { code: 4001, message: "昵称无效" }
      });
    }
    expect(await read("SELECT nickname,status FROM user WHERE id=4")).toEqual([{ nickname: null, status: 10 }]);
    expect(await read("SELECT avatar_id FROM user_info WHERE user_id=4")).toEqual([{ avatar_id: null }]);
    const nickname = "𠮷".repeat(255);
    expect(await command("v1/user/update", 4, { nickname })).toMatchObject({ status: 200, body: { data: { userData: { nickname } } } });
    expect(await read("SELECT nickname FROM user WHERE id=4")).toEqual([{ nickname }]);
  });

  it("keeps nickname errors local to the affected creation row", async () => {
    const invalid = { username: "invalid-name", password, role: "user", nickname: "字".repeat(256) };
    expect(await command(plugin + "create-user", 2, invalid)).toMatchObject({
      status: 400, body: { code: 4001, message: "昵称无效" }
    });
    const result = await command(plugin + "batch-create-users", 2, {
      users: [invalid, { ...invalid, username: "valid-name", nickname: " 🚲 " }, { ...invalid, username: "other-invalid", nickname: "\ud800" }]
    });
    expect(result).toMatchObject({ status: 200, body: { data: { total: 3, success: 1, failed: 2, results: [
      { index: 0, success: false, error: "昵称无效" }, { index: 1, success: true }, { index: 2, success: false, error: "昵称无效" }
    ] } } });
    expect(await read("SELECT nickname FROM user WHERE username IN ('invalid-name','valid-name','other-invalid')")).toEqual([{ nickname: "🚲" }]);
  });

  it("keeps verification for a normalized match with a legacy padded email", async () => {
    const email = " learner@example.invalid  ";
    await conn.query("UPDATE user SET email=?,email_verified_at=77 WHERE id=4", [email]);
    const action = plugin + "update-user";
    expect(await command(action, 2, { id: 4, email: email.trim(), nickname: "new" })).toMatchObject({ status: 200 });
    expect(await read("SELECT email,email_verified_at,nickname FROM user WHERE id=4")).toEqual([
      { email, email_verified_at: 77, nickname: "new" }
    ]);
    expect((await command(action, 2, { id: 4, email: null })).status).toBe(200);
    expect(await read("SELECT email,email_verified_at FROM user WHERE id=4")).toEqual([{ email: null, email_verified_at: null }]);
  });

  it("rejects non-text contacts before a create, update or legacy personal edit", async () => {
    const state = "SELECT nickname,email,email_verified_at,status FROM user WHERE id=4";
    const before = await read(state);
    for (const value of [0, false, [], { title: "invalid" }]) {
      expect(await command(plugin + "update-user", 2, { id: 4, email: value, status: 0 })).toMatchObject({
        status: 400, body: { code: 4001, message: "邮箱无效" }
      });
      expect(await command(plugin + "create-user", 2, { username: "invalid-contact", nickname: value, password })).toMatchObject({
        status: 400, body: { code: 4001, message: "昵称无效" }
      });
      expect(await command("v1/person/update", 1, { nickname: value }, { id: "4" })).toMatchObject({
        status: 400, body: { message: "用户资料无效" }
      });
      const entry = { username: "invalid-contact", email: value, password, role: "user" };
      expect(await command(plugin + "batch-create-users", 2, { users: [entry] })).toMatchObject({
        status: 400, body: { code: 4003, data: { results: [{ success: false, error: "邮箱无效" }] } }
      });
    }
    expect(await read(state)).toEqual(before);
    expect(await read("SELECT id FROM user WHERE username='invalid-contact'")).toEqual([]);
  });

  it("rejects damaged usernames and emails without changing an existing account", async () => {
    const fields = "SELECT username,nickname,email,email_verified_at,status,updated_at FROM user WHERE id=4";
    await conn.query("UPDATE user SET email='kept@example.invalid',email_verified_at=42 WHERE id=4");
    const before = await read(fields);
    for (const value of ["\ud800", "a".repeat(256)]) {
      expect(await command(plugin + "create-user", 2, { username: value, password })).toMatchObject({
        status: 400, body: { code: 4001, message: "用户名无效" }
      });
      expect(await command(plugin + "create-user", 2, { username: "new-name", email: value, password })).toMatchObject({
        status: 400, body: { code: 4001, message: "邮箱无效" }
      });
      expect(await command(plugin + "update-user", 2, { id: 4, nickname: "changed", email: value, status: 0 })).toMatchObject({
        status: 400, body: { code: 4001, message: "邮箱无效" }
      });
    }
    expect(await read(fields)).toEqual(before);
    expect(await read("SELECT id FROM user WHERE username='new-name'")).toEqual([]);
  });

  it("checks the actual username capacity and keeps unrelated batch rows", async () => {
    expect(await command(plugin + "create-user", 2, { username: "字".repeat(101), password })).toMatchObject({
      status: 400, body: { code: 4001, message: "用户名无效" }
    });
    const base = { password, role: "user" };
    const result = await command(plugin + "batch-create-users", 2, { users: [
      { ...base, username: "bad\ud800" }, { ...base, username: "kept-name", email: " kept@example.invalid " },
      { ...base, username: "third", email: "x".repeat(256) }
    ] });
    expect(result).toMatchObject({ status: 200, body: { data: { total: 3, success: 1, failed: 2, results: [
      { index: 0, success: false, error: "用户名无效" }, { index: 1, success: true }, { index: 2, success: false, error: "邮箱无效" }
    ] } } });
    expect(await read("SELECT username,email FROM user WHERE username IN ('kept-name','third')")).toEqual([
      { username: "kept-name", email: "kept@example.invalid" }
    ]);
  });

  it("reports a concurrent username winner after a stale preflight, including in a batch", async () => {
    const row = { username: "LEARNER", password, role: "user" };
    for (const batch of [false, true]) {
      let first = true;
      const racing = { async query(sql: string, args: unknown[]) {
        if (first && sql.includes("FROM user WHERE username=?")) {
          first = false;
          return [[]];
        }
        return conn.query(sql, args);
      } } as unknown as PoolConnection;
      const result = await executeSharedCommand(racing, {
        actorId: 2, action: plugin + (batch ? "batch-create-users" : "create-user"),
        body: batch ? { users: [row] } : row, params: {}, device: false
      });
      expect(first).toBe(false);
      if (batch) {
        expect(result).toMatchObject({ status: 400, body: { code: 4003, data: { results: [
          { index: 0, success: false, error: "用户名已存在" }
        ] } } });
      } else {
        expect(result).toEqual({ status: 409, body: { code: 4002, message: "用户名已存在" } });
      }
    }
    expect(await read("SELECT id FROM user WHERE username='learner'")).toEqual([{ id: 4 }]);
  });

  it("only reports a duplicate email when the submitted address belongs to another account", async () => {
    await conn.query("UPDATE user SET email='held@example.invalid' WHERE id=5");
    expect(await command(plugin + "update-user", 2, { id: 4, email: "HELD@example.invalid" })).toEqual({
      status: 409, body: { code: 4002, message: "用户名或邮箱已存在" }
    });
    expect(await read("SELECT email FROM user WHERE id=4")).toEqual([{ email: null }]);
  });

  it("does not report profile or unrelated index errors as account conflicts", async () => {
    for (const stage of ["INSERT INTO user_info", "UPDATE user SET ?"]) {
      const broken = { async query(sql: string, args: unknown[]) {
        if (sql.startsWith(stage)) throw Object.assign(new Error("private index details"), { errno: 1062 });
        return conn.query(sql, args);
      } } as unknown as PoolConnection;
      const adding = stage.startsWith("INSERT");
      const result = await executeSharedCommand(broken, {
        actorId: 2, action: plugin + (adding ? "create-user" : "update-user"),
        body: adding ? { username: "new-name", password } : { id: 4, nickname: "changed" },
        params: {}, device: false
      });
      expect(result).toEqual({ status: 500, body: { code: 5000, message: adding ? "创建用户失败" : "更新用户失败" } });
    }
  });

  it("stops a batch if a failed savepoint cannot be rolled back", async () => {
    let attempts = 0;
    const broken = { async query(sql: string, args: unknown[]) {
      if (sql.startsWith("INSERT INTO user SET")) {
        attempts++;
        throw Object.assign(new Error("deadlock"), { errno: 1213 });
      }
      if (sql.startsWith("ROLLBACK TO SAVEPOINT")) throw Object.assign(new Error("savepoint lost"), { errno: 1305 });
      return conn.query(sql, args);
    } } as unknown as PoolConnection;
    const users = ["first-row", "second-row"].map(username => ({ username, role: "user", password }));
    const result = await executeSharedCommand(broken, {
      actorId: 2, action: plugin + "batch-create-users", body: { users }, params: {}, device: false
    });
    expect(result).toEqual({ status: 500, body: { code: 5000, message: "用户管理操作失败" } });
    expect(attempts).toBe(1);
  });

  it("keeps role memberships and permissions on the same snapshot during reconciliation", async () => {
    const reader = new LegacyIdentityReader();
    try {
      await reader.withReconciliationSnapshot({ ids: [6, 5, 6, 1000] }, async (users, permissions) => {
        expect(users.map(user => user.id)).toEqual([6, 5, 6]);
        expect(users[0]).toMatchObject({ roles: ["user"], userInfo: { original: 101 }, organizations: [{ id: 1 }] });
        await conn.query("INSERT INTO auth_assignment (user_id,item_name) VALUES ('6','extra')");
        await conn.commit();
        expect((await permissions()).permissionsFor(6)).toEqual([]);
      });
      await reader.withReconciliationSnapshot({ afterId: 5, limit: 1 }, async (users, permissions) => {
        expect(users.map(user => user.id)).toEqual([6]);
        expect((await permissions()).permissionsFor(6)).toMatchObject([{ name: "extra", source: "direct" }]);
      });
    } finally {
      await reader.onModuleDestroy();
      await conn.query("DELETE FROM auth_assignment WHERE user_id='6' AND item_name='extra'");
      await conn.commit();
    }
  });

  it("returns the same account, earliest profile, roles and memberships in all legacy projections", async () => {
    const reader = new LegacyIdentityReader();
    try {
      const user = await reader.getUserById(6);
      expect(user).toMatchObject({ id: 6, roles: ["user"], userInfo: { original: 101 }, organizations: [{ id: 1 }] });
      expect(await reader.listUsers({ afterId: 5, limit: 1 })).toEqual([user]);
      const members = await reader.listUsersByOrganization(1);
      expect(members.map(row => row.id)).toEqual([3, 4, 6]);
      expect(members.at(-1)).toEqual(user);
      const page = await reader.listManagedUsers({ page: 1, pageSize: 10, sort: "id", order: "asc" });
      expect(page.users.find(row => row.id === 6)).toEqual(user);
      expect(await reader.getUserById(1000)).toBeNull();
    } finally { await reader.onModuleDestroy(); }
  });

  it("reconciles one profile per account for both explicit IDs and cursor pages", async () => {
    const reader = new LegacyIdentityReader();
    try {
      const first = { id: 6, username: "daisy", status: 10, nickname: null, userInfo: { original: 101 } };
      const missing = { id: 5, username: "external", status: 10, nickname: null, userInfo: null };
      expect(await reader.listProfiles({ ids: [6, 1000, 5] })).toEqual([first, missing]);
      expect(await reader.listProfiles({ afterId: 4, limit: 2 })).toEqual([missing, first]);
      expect(await reader.listProfiles({ afterId: 4, limit: 1 })).toEqual([missing]);
    } finally { await reader.onModuleDestroy(); }
  });

  it("A01 reads and updates only the lowest profile id among seven historical records", async () => {
    const reader = new LegacyIdentityReader();
    try {
      expect(await reader.getUserById(6)).toMatchObject({ userInfo: { original: 101 } });
    } finally { await reader.onModuleDestroy(); }
    const result = await command("v1/user/update", 6, { info: { updated: true } });
    expect(result).toMatchObject({ status: 200, body: { data: {
      userInfo: { info: { updated: true }, gold: 101, points: 101 }
    } } });
    expect(await read("SELECT id,info,gold,points FROM user_info WHERE user_id=6 ORDER BY id"))
      .toEqual([101, 102, 103, 104, 105, 106, 107].map(id => ({
        id, info: id === 101 ? { updated: true } : { original: id }, gold: id, points: id
      })));
  });

  it("A02–A03 inserts profiles and memberships atomically and rolls back only failed batch rows", async () => {
    const create = { username: "created", password, organization_ids: [1, 2], email: "u@example.invalid" };
    const response = await command(plugin + "create-user", 1, create);
    expect(response).toMatchObject({ status: 200, body: { data: { roles: ["user"], organizations: [{ id: 1 }, { id: 2 }] } } });
    expect(JSON.stringify(response)).not.toMatch(/password_hash|auth_key/);
    expect((await command(plugin + "create-user", 1, create)).status).toBe(409);
    const batch = await command(plugin + "batch-create-users", 2, { users: [
      { ...create, username: "unique", email: null, role: "manager" },
      { ...create, username: "collision", role: "user" },
      { ...create, role: "user" },
      { ...create, username: "other", role: "root" }
    ] });
    expect(batch).toMatchObject({ status: 200, body: { data: { total: 4, success: 1, failed: 3,
      results: [ { index: 0, success: true }, { index: 1, success: false }, { index: 2, success: false }, { index: 3, success: false } ] } } });
    expect(await read("SELECT id FROM user WHERE username IN ('unique','collision','other')")).toHaveLength(1);
  });

  it("rolls back shared registration when the next auto id has an orphan grant, preserving the grant", async () => {
    await conn.query("INSERT INTO user(id,username) VALUES(77770,'sequence_marker')");
    await conn.query("INSERT INTO auth_assignment(user_id,item_name) VALUES('77771','admin')");
    await conn.commit();
    const registration = new AccountRegistrationRepository();
    try {
      await expect(registration.register({ username: "new_account", password })).rejects.toMatchObject({
        status: 409, body: { code: "REGISTRATION_ACCOUNT_CONFLICT" }
      });
      expect(await read("SELECT id FROM user WHERE id=77771")).toHaveLength(0);
      expect(await read("SELECT id FROM user_info WHERE user_id=77771")).toHaveLength(0);
      expect(await read("SELECT item_name FROM auth_assignment WHERE user_id='77771'")).toEqual([{ item_name: "admin" }]);
    } finally { await registration.onModuleDestroy(); }
  });

  it.each(["v1/person/delete", plugin + "delete-user"])("%s does not revoke a contributor when deletion would remove another author's work", async action => {
    await conn.query("INSERT INTO verse(id,author_id,updater_id) VALUES(7,5,4),(8,4,4)");
    const remove = () => command(action, 1, { id: 4 }, { id: "4" });
    const blocked = async () => {
      const result = await remove();
      expect(result).toMatchObject({ status: 409, body: { code: action.startsWith(plugin) ? 4091 : 0 } });
      expect(result.revokeUserIds).toBeUndefined();
      expect(await read("SELECT item_name FROM auth_assignment WHERE user_id='4'")).toHaveLength(2);
    };
    await blocked();
    await conn.query("UPDATE verse SET updater_id=5 WHERE id=7");
    await conn.query("INSERT INTO snapshot(id,verse_id,created_by) VALUES(1,7,4)");
    await blocked();
    await conn.query("UPDATE snapshot SET created_by=5 WHERE id=1");
    expect(await remove()).toMatchObject({ status: 200, revokeUserIds: [4] });
    expect(await read("SELECT id FROM verse")).toEqual([{ id: 7 }]);
    expect(await read("SELECT id FROM snapshot")).toEqual([{ id: 1 }]);
  });

  it.each(["v1/person/delete", plugin + "delete-user"])("%s preserves shared file references before detaching avatars", async action => {
    await conn.query("INSERT INTO file(id,user_id) VALUES(9,4)");
    await conn.query("INSERT INTO user_info(user_id,avatar_id,points) VALUES(5,9,37)");
    await conn.query("INSERT INTO verse(id,author_id,image_id) VALUES(7,5,9),(8,4,9)");
    await conn.query("INSERT INTO space(id,user_id,mesh_id,image_id) VALUES(5,5,9,9)");
    await conn.query("INSERT INTO edu_class(id,image_id) VALUES(1,9)");
    const remove = () => command(action, 1, { id: 4 }, { id: "4" });
    for (const sql of ["UPDATE space SET mesh_id=8", "UPDATE verse SET image_id=8 WHERE id=7", "UPDATE edu_class SET image_id=8"]) {
      const result = await remove();
      expect(result).toMatchObject({ status: 409, body: { code: action.startsWith(plugin) ? 4091 : 0 } });
      expect(result.revokeUserIds).toBeUndefined();
      expect(await read("SELECT item_name FROM auth_assignment WHERE user_id='4'")).toHaveLength(2);
      expect(await read("SELECT avatar_id,points FROM user_info WHERE user_id=5")).toEqual([{ avatar_id: 9, points: 37 }]);
      await conn.query(sql);
    }
    expect(await remove()).toMatchObject({ status: 200, revokeUserIds: [4] });
    expect(await read("SELECT id FROM verse")).toEqual([{ id: 7 }]);
    expect(await read("SELECT image_id,mesh_id FROM space")).toEqual([{ image_id: null, mesh_id: 8 }]);
  });

  it.each(["v1/person/delete", plugin + "delete-user"])("%s keeps a school when its principal is removed", async action => {
    await conn.query("INSERT INTO edu_school(id,principal_id) VALUES(1,4),(2,4)");
    const remove = () => command(action, 1, { id: 4 }, { id: "4" });
    for (const id of [1, 2]) {
      const result = await remove();
      expect(result).toMatchObject({ status: 409, body: { code: action.startsWith(plugin) ? 4091 : 0 } });
      expect(result.revokeUserIds).toBeUndefined();
      expect(await read("SELECT item_name FROM auth_assignment WHERE user_id='4'")).toHaveLength(2);
      await conn.query("UPDATE edu_school SET principal_id=? WHERE id=?", [id === 1 ? 5 : null, id]);
    }
    expect(await remove()).toMatchObject({ status: 200, revokeUserIds: [4] });
    expect(await read("SELECT principal_id FROM edu_school ORDER BY id")).toEqual([{ principal_id: 5 }, { principal_id: null }]);
  });

  it.each(["v1/person/delete", plugin + "delete-user"])("%s only clears the avatar of another account", async action => {
    await conn.query("INSERT INTO file(id,user_id) VALUES(9,4)");
    await conn.query("INSERT INTO user_info(user_id,avatar_id,gold,points) VALUES(5,9,20,37),(5,8,17,29)");
    await conn.query("INSERT INTO auth_assignment(user_id,item_name) VALUES('04','manager')");
    const result = await command(action, 1, { id: 4 }, { id: "4" });
    expect(result).toMatchObject({ status: 200, revokeUserIds: [4] });
    expect(await read("SELECT id FROM file WHERE id=9")).toHaveLength(0);
    expect(await read("SELECT id FROM user_info WHERE user_id=4")).toHaveLength(0);
    expect(await read("SELECT avatar_id,gold,points FROM user_info WHERE user_id=5 ORDER BY id")).toEqual([
      { avatar_id: null, gold: 20, points: 37 }, { avatar_id: 8, gold: 17, points: 29 }
    ]);
    expect(await read("SELECT user_id FROM auth_assignment WHERE user_id IN ('4','04')")).toEqual([{ user_id: "04" }]);
  });

  it("rejects malformed status before changing the target or revoking sessions", async () => {
    for (const status of [null, false, [], 1, 10.5, "10x", 32768]) {
      const result = await command(plugin + "update-user", 2, { id: 4, status, nickname: "not saved" });
      expect(result).toMatchObject({ status: 400, body: { code: 4001, message: "账号状态无效" } });
      expect(result.revokeUserIds).toBeUndefined();
    }
    expect(await read("SELECT nickname,status FROM user WHERE id=4")).toEqual([{ nickname: null, status: 10 }]);
  });

  it("A04–A06 revokes disabled, password-changed and deleted users while protecting self and root", async () => {
    expect((await command(plugin + "update-user", 1, { id: 4, status: 0 })).revokeUserIds).toEqual([4]);
    expect((await command("v1/user/update", 4, { nickname: "blocked" })).status).toBe(401);
    expect((await command(plugin + "update-user", 1, { id: 4, status: 10, password })).revokeUserIds).toEqual([4]);
    expect((await command(plugin + "delete-user", 2, { id: 1 })).status).toBe(403);
    expect((await command(plugin + "delete-user", 2, { id: 2 })).status).toBe(403);
    expect((await command(plugin + "delete-user", 2, { id: 4 })).revokeUserIds).toEqual([4]);
    expect(await read("SELECT * FROM work")).toEqual([{ id: 2, author_id: 5 }]);
    expect(await read("SELECT user_id FROM auth_assignment WHERE user_id='4'")).toHaveLength(0);
  });

  it("matches individually locked roles even for padded IDs, mixed-case names and permission entries", async () => {
    await conn.query("INSERT INTO auth_assignment(user_id,item_name) VALUES ('04','root'),('4 ','Manager'),('6','Admin')");
    const ids = [4, 6, 5];
    const grouped = await directRolesByUser(conn, ids);
    for (const id of ids) {
      expect(grouped.get(id)?.slice().sort()).toEqual((await directRoles(conn, id)).sort());
    }
    expect(grouped.get(4)?.slice().sort()).toEqual(["manager", "user"]);
    expect(grouped.get(6)?.slice().sort()).toEqual(["admin", "user"]);
    const result = await command("v1/plugin-campus/password", 3, { organization_id: 1, user_ids: [4, 6] });
    expect(result).toMatchObject({ status: 403, body: { code: 2003, data: { user_id: 6 } } });
  });

  it("A09–A10 rechecks campus scope, handles per-row failures and forbids device credentials", async () => {
    const action = "v1/plugin-campus/password";
    const input = { user_ids: [4, 6], organization_id: 1, password: "daisy?Red99!" };
    expect((await command(action, 3, input, {}, true)).status).toBe(403);
    expect((await command(action, 3, { ...input, user_ids: [4, 5] })).status).toBe(403);
    expect((await command(action, 3, { ...input, organization_id: 2 })).status).toBe(403);
    expect((await command("v1/person/create", 1, { username: "unused", password })).status).toBe(403);
    const response = await command(action, 3, input);
    expect(response).toMatchObject({ status: 200, revokeUserIds: [4], body: { data: { success_count: 1, failed_count: 1 } } });
    const [user] = await read("SELECT password_hash FROM user WHERE id=4");
    expect(await verifyLegacyPassword(input.password, user.password_hash)).toBe(true);
    expect((await read("SELECT password_hash FROM user WHERE id=6"))[0].password_hash).toBeNull();
  });

  it("R01–R03 honors route and business grants and current role membership, never token-supplied privileges", async () => {
    const route = plugin + "change-role";
    const can = (id: number) => authorizeSharedPermission(conn, id, route, "user-management.change-role");
    expect(await can(4)).toBe(false);
    expect((await command(route, 4, { roles: ["root"], id: 5, role: "manager" })).status).toBe(403);
    expect((await command(route, 1, { id: 4, role: "admin", expected_roles: ["user"] })).status).toBe(200);
    expect(await can(4)).toBe(true);
    expect((await command(route, 1, { id: 4, role: "manager", expected_roles: ["user"] })).status).toBe(409);
    expect((await command(route, 1, { id: 4, role: "root" })).status).toBe(400);
    for (const scope of [{ organization_ids: [1] }, { organizationIds: [1] }, { scopeType: "school" }, { campusId: 2 }]) {
      expect((await command(route, 1, { id: 4, role: "manager", ...scope })).status).toBe(400);
    }
    expect((await command("v1/person/auth", 1, { id: 4, auth: "user", expected_roles: ["user"] })).status).toBe(409);
    expect((await command("v1/person/auth", 1, { id: 4, auth: "user" })).status).toBe(200);
    expect(await can(4)).toBe(false);
    expect(await read("SELECT item_name FROM auth_assignment WHERE user_id='4' ORDER BY item_name")).toEqual([{ item_name: "extra" }, { item_name: "user" }]);
    expect((await command("v1/person/update", 2, { nickname: "Editor" }, { id: "4" })).status).toBe(200);
    expect((await command("v1/person/delete", 2, {}, { id: "1" })).status).toBe(400);
    expect((await command("v1/person/delete", 1, {}, { id: "4" })).status).toBe(200);
  });

  it("replaces a large organization set in bounded writes and preserves stale checks", async () => {
    const ids = Array.from({ length: 501 }, (_, index) => index + 10);
    await conn.query("INSERT INTO organization(id,title,name) VALUES ?", [ids.map(id => [id, "Group " + id, "group-" + id])]);
    const query = vi.spyOn(conn, "query");
    try {
      const result = await command(plugin + "update-user", 1, {
        id: 4, organization_ids: [...ids].reverse().concat(ids[0]), expected_organization_ids: [1]
      });
      expect(result.status).toBe(200);
      const inserts = query.mock.calls.filter(([sql]) => String(sql).startsWith("INSERT INTO user_organization"));
      expect(inserts).toHaveLength(3);
      expect((await command(plugin + "update-user", 1, {
        id: 4, organization_ids: [], expected_organization_ids: [1]
      })).status).toBe(409);
      const actual = await read("SELECT organization_id FROM user_organization WHERE user_id=4 ORDER BY organization_id");
      expect(actual.map(row => row.organization_id)).toEqual(ids);
    } finally { query.mockRestore(); }
  });

  it("checks organization titles before creating or renaming, preserving the original value on rejection", async () => {
    const update = "v1/organization/update";
    const create = "v1/organization/create";
    const bad = { title: "课\ud800件", name: "new-school" };
    const invalid = { status: 422, body: { code: 4220, errors: { title: ["Title必须是一条字符串。"] } } };
    expect(await command(create, 1, bad)).toMatchObject(invalid);
    expect(await read("SELECT id FROM organization WHERE name='new-school'")).toHaveLength(0);
    expect((await command(update, 1, bad, { id: "500" })).status).toBe(404);
    const title = "𠮷".repeat(255);
    expect((await command(update, 1, { title }, { id: "1" })).status).toBe(200);
    expect(await command(update, 1, bad, { id: "1" })).toMatchObject(invalid);
    expect((await read("SELECT title FROM organization WHERE id=1"))[0].title).toBe(title);
  });

  it("R04–R05 and F02 keep mixed updates atomic and refuse stale membership edits", async () => {
    expect((await command("v1/organization/create", 1, { title: "A", name: "alpha" })).status).toBe(422);
    expect((await command("v1/organization/create", 1, { title: "Other", name: "other" })).status).toBe(200);
    expect((await command("v1/organization/update", 1, { title: "Renamed" }, { id: "1" })).status).toBe(200);
    for (const op of ["bind-user", "unbind-user"]) {
      expect((await command("v1/organization/" + op, 1, { organization_id: 2, user_id: 4 })).status).toBe(200);
    }
    const update = (extra: Record<string, unknown>) => command(plugin + "update-user", 1, { nickname: "New", id: 4, ...extra });
    expect((await update({ organization_ids: [99] })).status).toBe(422);
    expect((await read("SELECT nickname FROM user WHERE id=4"))[0].nickname).toBeNull();
    expect((await update({})).status).toBe(200);
    expect((await update({ expected_organization_ids: [1], organization_ids: [2, 2] })).status).toBe(200);
    expect((await update({ nickname: "Stale", expected_organization_ids: [1], organization_ids: [] })).status).toBe(409);
    expect((await read("SELECT nickname FROM user WHERE id=4"))[0].nickname).toBe("New");
    expect((await update({ expected_organization_ids: [2], organization_ids: [] })).status).toBe(200);
    expect(await read("SELECT * FROM user_organization WHERE user_id=4")).toHaveLength(0);
  });
});
