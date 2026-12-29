import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { authorizeSharedPermission, executeSharedCommand } from "../src/shared-user-commands.js";
import { sharedInvitation } from "../src/shared-user-invitations.js";

const plugin = "v1/plugin-user/change-role";
const business = "user-management.change-role";
const path = "@restful/" + plugin;
const role = { name: "admin", item_name: "admin" };
const grant = (name: string) => ({ name, item_name: name });
const edge = (name: string, parent: string) => ({ name, parent });

function allowed(...rows: unknown[]) {
  const conn = { query: vi.fn().mockResolvedValue([rows]) } as unknown as PoolConnection;
  return authorizeSharedPermission(conn, 9, plugin, business);
}

describe("shared user permissions", () => {
  it("requires independent route and named grants, including inherited permissions", async () => {
    expect(await allowed(grant("/*"))).toBe(false);
    expect(await allowed(grant(business))).toBe(false);
    expect(await allowed(grant(path), grant(business))).toBe(true);
    expect(await allowed(grant("@restful/v1/plugin-user/*"), edge(business, "operators"), edge("operators", "admin"), role)).toBe(true);
  });

  it("denies an unassigned cycle or unknown rule, including on intermediate parents", async () => {
    expect(await allowed(grant(path), edge(business, "a"), edge("a", business))).toBe(false);
    expect(await allowed(grant(path), edge(business, "a"), { ...edge("a", "admin"), rule_name: "未知" }, role)).toBe(false);
    expect(await allowed(grant(path), { ...grant(business), rule_name: "label", rule_data: "not-serialized" })).toBe(false);
  });

  it("does not let a wildcard override PersonRule denying non-POST mutation", async () => {
    const classname = "api\\modules\\v1\\components\\PersonRule";
    const rows = [grant("/*"), { name: "@restful/v1/person/update", rule_name: "人员", rule_data: 'O:' + classname.length + ':"' + classname + '":0:{}' }];
    const conn = { query: vi.fn().mockResolvedValue([rows]) } as unknown as PoolConnection;
    expect(await authorizeSharedPermission(conn, 9, "v1/person/update")).toBe(false);
  });

  it("rejects invalid identifiers and wildcard injection before accessing MySQL", async () => {
    const query = vi.fn();
    const conn = { query } as unknown as PoolConnection;
    expect(await authorizeSharedPermission(conn, -1, plugin, business)).toBe(false);
    expect(await authorizeSharedPermission(conn, 9, "v1/plugin-user/*", business)).toBe(false);
    expect(await authorizeSharedPermission(conn, 9, plugin, "/*")).toBe(false);
    expect(query).not.toHaveBeenCalled();
  });

  it("refuses a disabled actor before inspecting the requested target", async () => {
    const query = vi.fn().mockResolvedValue([[{ id: 9, status: 0 }]]);
    const conn = { query } as unknown as PoolConnection;
    const result = await executeSharedCommand(conn, { actorId: 9, action: plugin, body: { id: 21, role: "user" }, params: {}, device: false });
    expect(result.status).toBe(401);
    expect(query).toHaveBeenCalledTimes(1);
  });

  it("does not return raw database failures or password material", async () => {
    const conn = { query: vi.fn().mockRejectedValue(new Error("SELECT x FROM user failed with secret input")) } as unknown as PoolConnection;
    const result = await executeSharedCommand(conn, { actorId: 9, action: plugin, body: { password: "private" }, params: {}, device: false });
    expect(result.status).toBe(500);
    expect(JSON.stringify(result)).not.toMatch(/SELECT|secret|private/);
  });
});

describe("plugin role request validation", () => {
  it.each([
    { body: {}, authorized: false, status: 403, code: 2003 },
    { body: {}, authorized: true, status: 400, code: 4001 },
    { body: { role: "root" }, authorized: true, status: 400, code: 4001 },
    { body: { role: "user" }, authorized: true, status: 404, code: 4004 }
  ])("checks permissions, role and then user id for $body, authorized=$authorized", async ({ body, authorized, status, code }) => {
    const query = vi.fn()
      .mockResolvedValueOnce([[{ id: 9, status: 10 }]])
      .mockResolvedValueOnce([[{ name: "admin" }]])
      .mockResolvedValueOnce([authorized ? [grant(path), grant(business)] : []]);
    const conn = { query } as unknown as PoolConnection;
    const result = await executeSharedCommand(conn, { actorId: 9, action: plugin, body, params: {}, device: false });
    expect(result).toMatchObject({ status, body: { code } });
    expect(query).toHaveBeenCalledTimes(3);
  });
});

describe("shared invitation authorization", () => {
  it.each(["create", "delete"])("requires a named grant to %s invitations even with a route wildcard", async operation => {
    const action = "v1/plugin-user/" + operation + "-invitation";
    const query = vi.fn().mockResolvedValueOnce([[{ id: 9, status: 10 }]]).mockResolvedValueOnce([[grant("/*")]]);
    const result = await sharedInvitation({ query } as unknown as PoolConnection, undefined, action, 9, {}, false);
    expect(result).toEqual({ status: 403, body: { code: 2003, message: "没有权限执行此操作" } });
    expect(query.mock.calls[1][1][0]).toEqual([
      "@restful/" + action, "@restful/v1/plugin-user/*", "@restful/v1/*", "@restful/*", "/*",
      "user-management.manage-invitations"
    ]);
  });

  it.each([
    ["v1/plugin-user/create-invitation", true],
    ["v1/plugin-user/update-user", false],
    ["v1/plugin-user/unknown", false]
  ] as const)("rejects unsupported invitation commands after the actor lock for %s", async (action, device) => {
    const query = vi.fn().mockResolvedValueOnce([[{ id: 9, status: 10 }]]);
    const result = await sharedInvitation({ query } as unknown as PoolConnection, undefined, action, 9, {}, device);
    expect(result.status).toBe(403);
    expect(query).toHaveBeenCalledTimes(1);
  });
});

describe("shared command authorization and locking order", () => {
  const actorId = 9;
  const id = 21;
  const organization_id = 6;
  const roles = (...names: string[]) => names.map(name => ({ name }));
  const stale = { status: 409, body: { code: 4090, message: "账号权限或组织已变更，请刷新后重试" } };

  function fixture(action: string, actorRole: string, ...grants: string[]) {
    const query = vi.fn()
      .mockResolvedValueOnce([[{ id: actorId, status: 10 }]])
      .mockResolvedValueOnce([roles(actorRole)])
      .mockResolvedValueOnce([[grant("/*"), ...grants.map(grant)]]);
    const run = (body: Record<string, unknown>, params = {}) =>
      executeSharedCommand({ query } as unknown as PoolConnection, { actorId, action, body, params, device: false });
    return { query, run };
  }

  it.each([
    ["root", "admin", { scope: "school" }, 403, 2006, "root 用户角色不可修改"],
    ["admin", "manager", { scope: "school" }, 403, 2004, "不能修改比自己角色级别高的用户"],
    ["user", "manager", { scope: "school" }, 400, 4001, "全局角色不支持组织范围授权"],
    ["user", "manager", {}, 403, 2005, "不能赋予高于自己角色级别的角色"],
    ["user", "admin", {}, 409, 4090, stale.body.message]
  ] as const)("checks target %s before scope, grant level and stale roles for %s", async (target, actor, extra, status, code, message) => {
    const { query, run } = fixture(plugin, actor, business);
    query.mockResolvedValueOnce([[{ id }]]).mockResolvedValueOnce([roles(target)]);
    expect(await run({ id, role: "admin", expected_roles: [], ...extra })).toEqual({ status, body: { code, message } });
    expect(query.mock.calls.map(([sql, values]) => [sql.trim(), values])).toEqual([
      [expect.stringMatching(/FROM user WHERE id=\? FOR UPDATE$/), [actorId]],
      [expect.stringMatching(/FROM auth_assignment .*\s*WHERE a.user_id=\? LOCK IN SHARE MODE$/), [String(actorId)]],
      [expect.stringMatching(/^WITH RECURSIVE .*LOCK IN SHARE MODE$/s), [
        [path, "@restful/v1/plugin-user/*", "@restful/v1/*", "@restful/*", "/*", business], actorId, String(actorId)
      ]],
      [expect.stringMatching(/FROM user WHERE id=\? FOR UPDATE$/), [id]],
      [expect.stringMatching(/FROM auth_assignment .*\s*WHERE a.user_id=\? LOCK IN SHARE MODE$/), [String(id)]]
    ]);
  });

  it("uses path ids for legacy updates and blocks self-edits before reading target roles", async () => {
    const { query, run } = fixture("v1/person/update", "admin");
    query.mockResolvedValueOnce([[{ id: actorId }]]);
    expect(await run({ id }, { id: String(actorId) })).toEqual({
      status: 400, body: { name: "Bad Request", message: "不能修改自己", code: 0, status: 400 }
    });
    expect(query).toHaveBeenCalledTimes(4);
    expect(query.mock.calls[3][1]).toEqual([actorId]);
  });

  it("keeps legacy administrator assignment restrictions ahead of global scope and stale checks", async () => {
    const { query, run } = fixture("v1/person/auth", "admin");
    query.mockResolvedValueOnce([[{ id }]]).mockResolvedValueOnce([roles("user")]);
    expect(await run({ id, auth: "admin", scope: "school", expected_roles: [] })).toEqual({
      status: 400, body: { name: "Bad Request", message: "权限不足", code: 0, status: 400 }
    });
    expect(query).toHaveBeenCalledTimes(5);
  });

  it.each(["root", "admin"])("denies binding a %s before locking memberships", async target => {
    const { query, run } = fixture("v1/organization/bind-user", "manager", "organization.bind-user");
    query.mockResolvedValueOnce([[{ id }]]).mockResolvedValueOnce([[{ id: organization_id }]]).mockResolvedValueOnce([roles(target)]);
    expect(await run({ user_id: id, organization_id, expected_organization_ids: [] })).toEqual({
      status: 403, body: { code: 2003, message: "没有权限执行此操作" }
    });
    expect(query.mock.calls.slice(3)).toEqual([
      [expect.stringContaining("FROM user WHERE id=? FOR UPDATE"), [id]],
      [expect.stringContaining("FROM organization WHERE id=? LOCK IN SHARE MODE"), [organization_id]],
      [expect.stringContaining("WHERE a.user_id=? LOCK IN SHARE MODE"), [String(id)]]
    ]);
  });

  it("checks stale membership under lock before deleting an organization link", async () => {
    const { query, run } = fixture("v1/organization/unbind-user", "admin", "organization.bind-user");
    query.mockResolvedValueOnce([[{ id }]]).mockResolvedValueOnce([roles("user")]).mockResolvedValueOnce([[{ organization_id }]]);
    expect(await run({ user_id: id, organization_id, expected_organization_ids: [] })).toEqual(stale);
    expect(query).toHaveBeenCalledTimes(6);
    expect(query.mock.calls[5]).toEqual([expect.stringContaining("ORDER BY organization_id FOR UPDATE"), [id]]);
  });

  it("treats unbinding an absent user as a successful no-op", async () => {
    const { query, run } = fixture("v1/organization/unbind-user", "admin", "organization.bind-user");
    query.mockResolvedValueOnce([[]]);
    const data = { user_id: id, organization_id };
    expect(await run(data)).toEqual({ status: 200, body: { code: 0, message: "ok", data } });
    expect(query).toHaveBeenCalledTimes(4);
  });
});

describe("campus password changes in the shared transaction", () => {
  function campus(actorRole: string, user_ids: unknown, extra = {}) {
    const query = vi.fn()
      .mockResolvedValueOnce([[{ id: 9, status: 10 }]])
      .mockResolvedValueOnce([[{ name: actorRole }]])
      .mockResolvedValueOnce([[{ id: 6 }]]);
    const run = () => executeSharedCommand({ query } as unknown as PoolConnection, {
      actorId: 9, action: "v1/plugin-campus/password", params: {}, device: false,
      body: { organization_id: 6, user_ids, ...extra }
    });
    return { query, run };
  }

  it("checks the actor's membership before validating IDs", async () => {
    const { query, run } = campus("manager", ["01"]);
    query.mockResolvedValueOnce([[]]);
    expect(await run()).toEqual({ status: 403, body: { code: 2003, message: "不能管理非本组织账号" } });
    expect(query.mock.calls[3]).toEqual([expect.stringContaining("organization_id=? LOCK IN SHARE MODE"), [9, 6]]);
    expect(query).toHaveBeenCalledTimes(4);
  });

  it("rejects a newly protected target in request order after locking current roles, before any writes", async () => {
    const { query, run } = campus("manager", "5,2,5,8", { roles: ["root"] });
    query.mockResolvedValueOnce([[{ user_id: 9 }]])
      .mockResolvedValueOnce([[{ id: 2 }, { id: 5 }]])
      .mockResolvedValueOnce([[
        { user_id: 5, name: "user" }, { user_id: 2, name: "user" }, { user_id: 5, name: "admin" }
      ]]);
    expect(await run()).toEqual({
      status: 403, body: { code: 2003, message: "存在不可管理的目标账号", data: { user_id: 5 } }
    });
    expect(query.mock.calls.slice(4)).toEqual([
      [expect.stringMatching(/AND u.id IN \(\?\) ORDER BY u.username,u.id FOR UPDATE$/), [6, 9, [5, 2, 8]]],
      [expect.stringMatching(/u.id IN \(\?\).*LOCK IN SHARE MODE$/s), [[2, 5]]]
    ]);
  });

  it("locks roles in bounded groups without losing the request order across batches", async () => {
    const ids = Array.from({ length: 401 }, (_, i) => i + 20);
    const { query, run } = campus("root", ids.slice().reverse());
    query.mockResolvedValueOnce([ids.map(id => ({ id, username: "user" + id }))]);
    for (let start = 0; start < ids.length; start += 200) {
      const group = ids.slice(start, start + 200);
      query.mockResolvedValueOnce([group.map(user_id => ({ user_id, name: [45, 420].includes(user_id) ? "root" : "user" }))]);
    }
    expect(await run()).toMatchObject({ status: 403, body: { data: { user_id: 420 } } });
    expect(query).toHaveBeenCalledTimes(7);
    expect(query.mock.calls.slice(4).map(([, args]) => args[0].length)).toEqual([200, 200, 1]);
    for (const [sql] of query.mock.calls.slice(4)) {
      expect(sql).toContain("CAST(u.id AS CHAR CHARACTER SET ascii)");
      expect(sql).toMatch(/type\s*=\s*1/);
      expect(sql).toMatch(/LOCK IN SHARE MODE$/);
    }
  });

  it("preserves the first missing assignment and does not query roles for an empty scope", async () => {
    const empty = campus("root", [5]);
    empty.query.mockResolvedValueOnce([[]]);
    expect(await empty.run()).toMatchObject({ status: 403, body: { data: { user_id: 5 } } });
    expect(empty.query).toHaveBeenCalledTimes(4);
    const mixed = campus("root", [7, 5, 6]);
    mixed.query.mockResolvedValueOnce([[{ id: 5 }, { id: 6 }, { id: 7 }]])
      .mockResolvedValueOnce([[{ user_id: 6, name: "user" }, { user_id: 7, name: "user" }]]);
    expect(await mixed.run()).toMatchObject({ status: 403, body: { data: { user_id: 5 } } });
    expect(mixed.query).toHaveBeenCalledTimes(5);
  });

  it("excludes a single admin in explicit batch mode before validating the password", async () => {
    const { query, run } = campus("root", '[7,"7"]', { operation_scope: " BULK " });
    query.mockResolvedValueOnce([[{ id: 7, username: "operator" }]]).mockResolvedValueOnce([[{ name: "admin" }]]);
    expect(await run()).toEqual({ status: 422, body: { code: 4221, message: "统一操作没有可操作的普通用户" } });
    expect(query).toHaveBeenCalledTimes(5);
  });
});
