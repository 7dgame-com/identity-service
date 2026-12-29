import type { PoolConnection } from "mysql2/promise";
import { describe, expect, it, vi } from "vitest";
import { authorizeSharedPermission, executeSharedCommand } from "../src/shared-user-commands.js";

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
