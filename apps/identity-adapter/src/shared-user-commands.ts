import { randomBytes } from "node:crypto";
import { STATUS_CODES } from "node:http";
import type { PoolConnection, ResultSetHeader, RowDataPacket } from "mysql2/promise";
import { hashLegacyPassword } from "./legacy-password.js";
import { validatePasswordPolicy, type PasswordPolicyContext } from "./password-policy.js";
import {
  authorizeSharedPermission, directRoles, highestLevel, lockUser, roleLevels, type SharedUserRow
} from "./shared-user-permissions.js";

export { authorizeSharedPermission };

type Body = Record<string, unknown>;
type Command = { action: string; actorId: number; body: Body; params: Record<string, string>; device: boolean };
type Result = { status: number; body: unknown; revokeUserIds?: number[] };
type Fields = Record<string, string | number | null>;
type Context = Command & { conn: PoolConnection; actor: SharedUserRow; roles: string[] };
const now = () => Math.floor(Date.now() / 1000);
const str = (value: unknown) => typeof value === "string" ? value : "";
const optional = (value: unknown) => str(value).trim() || null;
function idOf(value: unknown): number {
  return (typeof value === "number" || typeof value === "string") && /^[1-9]\d*$/.test(String(value)) &&
    Number.isSafeInteger(+value) ? +value : 0;
}

const success = (body: unknown, revokeUserIds?: number[]): Result =>
  revokeUserIds?.length ? { status: 200, body, revokeUserIds } : { status: 200, body };
const failure = (status: number, code: number, message: string, extras: Body = {}): Result =>
  ({ status, body: { code, message, ...extras } });
const httpError = (status: number, message: string): Result =>
  ({ status, body: { name: STATUS_CODES[status], message, code: 0, status } });
const missing = () => failure(404, 4004, "用户不存在");
const denied = () => failure(403, 2003, "没有权限执行此操作");
const stale = () => failure(409, 4090, "账号权限或组织已变更，请刷新后重试");
const invalid = (message: string) => failure(400, 4001, message);

async function rows(conn: PoolConnection, sql: string, ...args: (number | string | number[])[]) {
  return (await conn.query<RowDataPacket[]>(sql, args))[0];
}
async function write(conn: PoolConnection, sql: string, ...args: (number | string | null | Fields)[]) {
  return (await conn.query<ResultSetHeader>(sql, args))[0];
}
function duplicate(error: unknown) {
  return (error as { errno?: number })?.errno === 1062;
}

// The enclosing request owns the transaction. A database deadlock may already
// have rolled it back; do not swallow a failed ROLLBACK TO SAVEPOINT.
async function oneRow<T>(conn: PoolConnection, run: () => Promise<T>): Promise<T | undefined> {
  await conn.query("SAVEPOINT shared_user_row");
  let result: T | undefined;
  try {
    result = await run();
  } catch {
    await conn.query("ROLLBACK TO SAVEPOINT shared_user_row");
  }
  await conn.query("RELEASE SAVEPOINT shared_user_row");
  return result;
}

function passwordErrors(value: unknown, account: PasswordPolicyContext) {
  return validatePasswordPolicy(str(value), account, true);
}

async function ensureProfile(conn: PoolConnection, id: number) {
  // The user row is locked first. Older schemas have a non-unique user_info.user_id.
  const [profile] = await rows(conn, "SELECT id FROM user_info WHERE user_id=? LIMIT 1 FOR UPDATE", id);
  if (!profile) await write(conn, "INSERT INTO user_info(user_id) VALUES (?)", id);
}
function organizations(conn: PoolConnection, id: number) {
  return rows(conn, `SELECT o.id,o.name,o.title FROM organization o JOIN user_organization u ON o.id=u.organization_id
    WHERE u.user_id=? ORDER BY o.title,o.id LOCK IN SHARE MODE`, id);
}
async function managed(conn: PoolConnection, user: SharedUserRow, roles: string[]) {
  const { id, username, nickname, email, status, created_at, updated_at } = user;
  return { id, username, nickname: nickname ?? username, email, status, created_at, updated_at, roles,
    organizations: await organizations(conn, id) };
}

async function updateProfile({ conn, actor, roles, body }: Context): Promise<Result> {
  const badProfile = () => httpError(400, "用户资料无效");
  const nickname = body.nickname === undefined ? actor.nickname : body.nickname;
  if (nickname !== null && (typeof nickname !== "string" || [...nickname].length > 255)) return badProfile();
  const changes: Fields = {};
  if (body.info !== undefined) {
    let info = body.info;
    if (typeof info === "string") {
      try { info = JSON.parse(info.replaceAll("'", '"')); } catch { return badProfile(); }
      if (info === null) return badProfile();
    }
    if (typeof info !== "object") return badProfile();
    changes.info = info === null ? null : JSON.stringify(info);
  }
  if (body.avatar_id !== undefined) {
    const avatar = idOf(body.avatar_id);
    if (body.avatar_id !== null && body.avatar_id !== "" &&
        (!avatar || !(await rows(conn, "SELECT id FROM file WHERE id=? LOCK IN SHARE MODE", avatar)).length)) return badProfile();
    changes.avatar_id = avatar || null;
  }
  await write(conn, "UPDATE user SET nickname=?,updated_at=? WHERE id=?", nickname, now(), actor.id);
  await ensureProfile(conn, actor.id);
  const [record] = await rows(conn, "SELECT id FROM user_info WHERE user_id=? LIMIT 1 FOR UPDATE", actor.id);
  if (Object.keys(changes).length) await write(conn, "UPDATE user_info SET ? WHERE id=?", changes, record.id);
  const [profile] = await rows(conn, "SELECT info,avatar_id,gold,points FROM user_info WHERE id=? FOR UPDATE", record.id);
  const [avatar] = profile.avatar_id
    ? await rows(conn, "SELECT id,md5,type,url,filename,size,`key` FROM file WHERE id=?", profile.avatar_id) : [];
  let info = profile.info;
  if (typeof info === "string") {
    try { info = JSON.parse(info); } catch { /* Retain the legacy text value. */ }
  }
  const { id, username, email, email_verified_at: verifiedAt } = actor;
  return success({ success: true, message: "ok", data: {
    id, userData: { username, nickname }, userInfo: { info, avatar: avatar ?? null, gold: profile.gold, points: profile.points },
    roles, organizations: await organizations(conn, id), email, emailVerified: !!verifiedAt, emailVerifiedAt: verifiedAt,
    emailBind: email ? { email, verified: !!verifiedAt, verifiedAt,
      verifiedAtFormatted: verifiedAt ? new Date((Number(verifiedAt) + 28800) * 1000).toISOString().slice(0, 19).replace("T", " ") : null } : null
  } });
}

function sortedIds(input: unknown): number[] | undefined {
  if (!Array.isArray(input) || !input.every(idOf)) return undefined;
  return [...new Set(input.map(Number))].sort((a, b) => a - b);
}

async function validateOrganizations(conn: PoolConnection, input: unknown): Promise<number[] | Result> {
  if (!Array.isArray(input)) return failure(422, 4220, "organization_ids 必须为数组");
  const ids = sortedIds(input);
  if (!ids) return failure(422, 4220, "organization_ids 仅允许正整数");
  if (ids.length && (await rows(conn, "SELECT id FROM organization WHERE id IN (?) ORDER BY id LOCK IN SHARE MODE", ids)).length !== ids.length) {
    return failure(422, 4220, "存在无效的 organization_ids");
  }
  return ids;
}

async function sameMembership(conn: PoolConnection, id: number, expected: unknown) {
  if (expected === undefined) return true;
  const ids = sortedIds(expected);
  if (!ids) return false;
  const existing = await rows(conn, "SELECT organization_id FROM user_organization WHERE user_id=? ORDER BY organization_id FOR UPDATE", id);
  return ids.length === existing.length && ids.every((org, index) => org === +existing[index].organization_id);
}

async function replaceMembership(conn: PoolConnection, id: number, ids: number[]) {
  await write(conn, "DELETE FROM user_organization WHERE user_id=?", id);
  for (const org of ids) {
    await write(conn, "INSERT INTO user_organization (user_id,organization_id) VALUES (?,?)", id, org);
  }
}

function sameRoles(roles: string[], expected: unknown) {
  if (expected === undefined) return true;
  if (!Array.isArray(expected) || expected.some(role => typeof role !== "string")) return false;
  const normalize = (values: string[]) => [...new Set(values.filter(role => roleLevels.has(role)))].sort().join(",");
  return normalize(roles) === normalize(expected);
}

const assigned = (role: string) => role === "user" ? ["user"] : ["user", role];
async function grantRoles(conn: PoolConnection, id: number, role: string, current: string[]) {
  let count = 0;
  for (const item of assigned(role)) {
    if (current.includes(item)) continue;
    const result = await write(conn,
      "INSERT INTO auth_assignment(item_name,user_id,created_at) SELECT name,?,? FROM auth_item WHERE name=? AND type=1",
      String(id), now(), item);
    if (result.affectedRows !== 1) throw new Error("Missing role configuration");
    count++;
  }
  return count;
}

async function insertAccount(conn: PoolConnection, body: Body, username: string, role: string, ids: number[]) {
  const time = now();
  const { insertId: id } = await write(conn, "INSERT INTO user SET ?", {
    username, nickname: optional(body.nickname), email: optional(body.email), password_hash: await hashLegacyPassword(str(body.password)),
    auth_key: randomBytes(24).toString("base64url"), status: Number(body.status ?? 10), created_at: time, updated_at: time
  });
  if ((await rows(conn, "SELECT item_name FROM auth_assignment WHERE user_id=? LIMIT 1 FOR UPDATE", String(id))).length ||
      (await rows(conn, "SELECT user_id FROM user_organization WHERE user_id=? LIMIT 1 FOR UPDATE", id)).length) {
    throw new Error("Existing grants found");
  }
  await write(conn, "INSERT INTO user_info(user_id) VALUES (?)", id);
  await grantRoles(conn, id, role, []);
  if (ids.length) await replaceMembership(conn, id, ids);
  return id;
}

const validStatus = (value: unknown) => value === undefined || value === 0 || value === 10 || value === "0" || value === "10";
async function createAccounts(ctx: Context, batch: boolean): Promise<Result> {
  const { conn, body, roles } = ctx;
  const ids = await validateOrganizations(conn, body.organization_ids === undefined ? [] : body.organization_ids);
  if (!Array.isArray(ids)) return ids;
  if (!batch) {
    const username = str(body.username);
    if (!username || !str(body.password)) return invalid("用户名和密码不能为空");
    if (!validStatus(body.status)) return invalid("账号状态无效");
    const errors = passwordErrors(body.password, { username, email: optional(body.email) });
    if (errors.length) return failure(400, 4003, "密码不符合要求", { errors });
    if ((await rows(conn, "SELECT id FROM user WHERE username=?", username)).length) return failure(409, 4002, "用户名已存在");
    try {
      const id = await insertAccount(conn, body, username, "user", ids);
      const user = await lockUser(conn, id);
      if (!user) throw new Error("Cannot read new account");
      return success({ code: 0, data: await managed(conn, user, ["user"]) });
    } catch (error) {
      if (duplicate(error)) return failure(409, 4002, "用户名或邮箱已存在");
      throw error;
    }
  }
  if (!Array.isArray(body.users) || !body.users.length || body.users.length > 100) return invalid("用户数组长度必须在 1-100 之间");
  let created = 0;
  const results: Body[] = [];
  for (const [index, item] of body.users.entries()) {
    const entry: Body = item && typeof item === "object" && !Array.isArray(item) ? item : {};
    const username = str(entry.username).trim();
    const role = str(entry.role);
    const reject = (error: string) => results.push({ index, username, success: false, error });
    const errors = passwordErrors(entry.password, { username, email: optional(entry.email) });
    if (!username || [...username].length > 64) reject("用户名不能为空且不超过64字符");
    else if (errors.length) reject(errors.join("；"));
    else if (!validStatus(entry.status)) reject("账号状态无效");
    else if (!roleLevels.has(role) || role === "root") reject("角色无效或不允许分配 root");
    else if (roleLevels.get(role)! > highestLevel(roles)) reject("不能分配高于自身的角色");
    else if ((await rows(conn, "SELECT id FROM user WHERE username=?", username)).length) reject("用户名已存在");
    else {
      const id = await oneRow(conn, () => insertAccount(conn, entry, username, role, ids));
      if (!id) reject("创建用户失败");
      else {
        created++;
        results.push({ index, username, success: true, id });
      }
    }
  }
  const data = { total: body.users.length, success: created, failed: body.users.length - created, results };
  return created ? success({ code: 0, data }) : failure(400, 4003, "批量创建失败，请查看失败详情", { data });
}

async function updateAccount(ctx: Context, target: SharedUserRow, roles: string[]): Promise<Result> {
  const { conn, body } = ctx;
  const ids = body.organization_ids === undefined ? null : await validateOrganizations(conn, body.organization_ids);
  if (ids !== null && !Array.isArray(ids)) return ids;
  if (ids !== null && !await sameMembership(conn, target.id, body.expected_organization_ids)) return stale();
  if (!body.password && ids === null && !["nickname", "email", "status"].some(key => Object.hasOwn(body, key))) {
    return invalid("没有要更新的字段");
  }
  if (!validStatus(body.status)) return invalid("账号状态无效");
  const changes: Fields = {};
  if (body.password) {
    const errors = passwordErrors(body.password, {
      username: target.username, email: target.email, newEmail: optional(body.email)
    });
    if (errors.length) return failure(400, 4003, "密码不符合要求", { errors });
    changes.password_hash = await hashLegacyPassword(str(body.password));
  }
  for (const key of ["nickname", "email", "status"] as const) {
    if (!Object.hasOwn(body, key)) continue;
    const value = key === "status" ? Number(body.status) : optional(body[key]);
    if (value !== target[key]) changes[key] = value;
  }
  if ("email" in changes) changes.email_verified_at = null;
  if (Object.keys(changes).length) {
    changes.updated_at = now();
    await write(conn, "UPDATE user SET ? WHERE id=?", changes, target.id);
    await ensureProfile(conn, target.id);
  }
  if (ids !== null) await replaceMembership(conn, target.id, ids);
  const updated = await lockUser(conn, target.id);
  if (!updated) return missing();
  const revoke = changes.password_hash || ("status" in changes && changes.status !== 10);
  return success({ code: 0, data: await managed(conn, updated, roles) }, revoke ? [target.id] : []);
}

async function assignRole(ctx: Context, target: SharedUserRow, roles: string[], legacy: boolean): Promise<Result> {
  const { conn, body } = ctx;
  const role = str(legacy ? body.auth : body.role);
  if (legacy && ctx.roles.includes("admin") && ["root", "admin"].includes(role)) return httpError(400, "权限不足");
  if (!roleLevels.has(role) || role === "root") {
    return legacy ? httpError(400, "无效的权限") : invalid(role === "root"
      ? "不允许通过此接口分配 root 角色" : "无效的角色，有效值: root, admin, manager, user");
  }
  if (["organization_id", "organization_ids", "organizationId", "organizationIds", "campus_id", "campusId",
    "scope", "scope_id", "scopeId", "scope_type", "scopeType"].some(key => Object.hasOwn(body, key))) {
    return invalid("全局角色不支持组织范围授权");
  }
  if (roleLevels.get(role)! > highestLevel(ctx.roles)) return failure(403, 2005, "不能赋予高于自己角色级别的角色");
  if (!sameRoles(roles, body.expected_roles)) return stale();
  const { id, username, email, status, created_at, updated_at } = target;
  await write(conn, "DELETE FROM auth_assignment WHERE user_id=? AND item_name IN ('manager','admin') AND item_name<>?", String(id), role);
  const count = await grantRoles(conn, id, role, roles);
  if (!legacy) return success({ code: 0, data: { id, username, email, status, created_at, updated_at, roles: assigned(role) } });
  const items = await rows(conn,
    `SELECT i.name,i.type,a.user_id FROM auth_item i LEFT JOIN auth_assignment a ON a.item_name=i.name AND a.user_id=?
      WHERE i.name NOT LIKE '/%' ORDER BY i.name`, String(id));
  const group = (present: boolean) => {
    const entries = items.filter(item => !!item.user_id === present).map(item => [item.name, +item.type === 1 ? "role" : "permission"]);
    return entries.length ? Object.fromEntries(entries) : [];
  };
  return success({ available: group(false), assigned: group(true), success: count });
}

async function modifyTarget(ctx: Context): Promise<Result> {
  const { action, params, actorId, conn, body } = ctx;
  const legacy = action.startsWith("v1/person/");
  const deleting = action.endsWith("/delete") || action.endsWith("/delete-user");
  const assigning = action.endsWith("/auth") || action.endsWith("/change-role");
  if (legacy && highestLevel(ctx.roles) < 3) return httpError(403, "权限不足");
  if (action === "v1/person/create") return httpError(403, "旧版人员创建已停用");
  const id = idOf(legacy && !assigning ? params.id : body.id);
  if (!id) return legacy ? httpError(400, "缺乏 id 数据") : missing();
  if (legacy && assigning && body.auth == null) return httpError(400, "缺乏 auth 数据");
  const target = await lockUser(conn, id);
  if (!target) return legacy ? httpError(400, "没有user") : missing();
  if (id === actorId && !assigning && (deleting || legacy)) {
    return legacy ? httpError(400, deleting ? "不能删除自己" : "不能修改自己") : failure(403, 2007, "不能删除当前登录用户");
  }
  const roles = await directRoles(conn, id);
  if (roles.includes("root")) {
    if (legacy) return httpError(400, deleting ? "root用户不可删除" : "root用户不可修改");
    return failure(403, 2006, assigning ? "root 用户角色不可修改" : "root 用户不可修改或删除");
  }
  if (highestLevel(roles) > highestLevel(ctx.roles)) return failure(403, 2004, "不能修改比自己角色级别高的用户");
  if (assigning) return assignRole(ctx, target, roles, legacy);
  if (legacy && !ctx.roles.includes("root") && (roles.includes("admin") || (!deleting && roles.includes("manager")))) {
    return httpError(400, "权限不足");
  }
  if (deleting) {
    await write(conn, "DELETE FROM auth_assignment WHERE user_id=?", String(id));
    const { affectedRows } = await write(conn, "DELETE FROM user WHERE id=?", id);
    if (affectedRows !== 1) return missing();
    return success(legacy ? { success: true } : { code: 0, message: "删除成功" }, [id]);
  }
  if (!legacy) return updateAccount(ctx, target, roles);
  if (!Object.hasOwn(body, "nickname")) return httpError(400, "缺乏 nickname 数据");
  const nickname = optional(body.nickname);
  await write(conn, "UPDATE user SET nickname=? WHERE id=?", nickname, id);
  await ensureProfile(conn, id);
  return success({ success: true, data: { id, username: target.username, nickname, organizations: await organizations(conn, id) } });
}

async function organization(ctx: Context): Promise<Result> {
  const { action, conn, body } = ctx;
  const error = (errors: Body) => failure(422, 4220, "参数校验失败", { errors });
  const ok = (data: Body) => success({ code: 0, message: "ok", data });
  const errors: Body = {};
  if (action.endsWith("-user")) {
    if ([body.user_id, body.organization_id].some(value => value == null || value === "")) {
      return failure(400, 4000, "缺少必要参数: user_id, organization_id");
    }
    const uid = idOf(body.user_id);
    const org = idOf(body.organization_id);
    const target = uid && await lockUser(conn, uid);
    const bind = action.endsWith("/bind-user");
    if (!uid || (!target && bind)) errors.user_id = ["User Id是无效的。"];
    if (!org || (bind && !(await rows(conn, "SELECT id FROM organization WHERE id=? LOCK IN SHARE MODE", org)).length)) {
      errors.organization_id = ["Organization Id是无效的。"];
    }
    if (Object.keys(errors).length) return error(errors);
    if (target) {
      const roles = await directRoles(conn, uid);
      if (roles.includes("root") || highestLevel(roles) > highestLevel(ctx.roles)) return denied();
      if (!await sameMembership(conn, uid, body.expected_organization_ids)) return stale();
      if (bind) {
        await write(conn, "INSERT INTO user_organization(user_id,organization_id) VALUES (?,?) ON DUPLICATE KEY UPDATE user_id=user_id", uid, org);
      } else {
        await write(conn, "DELETE FROM user_organization WHERE user_id=? AND organization_id=?", uid, org);
      }
    }
    return ok({ user_id: uid, organization_id: org });
  }
  const title = str(body.title).trim();
  if (!title || [...title].length > 255) errors.title = [title ? "Title只能包含至多255个字符。" : "Title不能为空。"];
  if (action === "v1/organization/create") {
    const name = str(body.name).toLowerCase().trim();
    const occupied = ['Name的值"' + name + '"已经被占用了。'];
    if ([...name].length > 64) errors.name = ["Name只能包含至多64个字符。"];
    else if (!/^[a-z0-9][a-z0-9-]*$/.test(name)) errors.name = [name ? "Name是无效的。" : "Name不能为空。"];
    else if ((await rows(conn, "SELECT id FROM organization WHERE name=?", name)).length) errors.name = occupied;
    if (Object.keys(errors).length) return error(errors);
    try {
      const result = await write(conn, "INSERT INTO organization (title,name,created_at,updated_at) VALUES (?,?,?,?)", title, name, now(), now());
      return ok({ id: result.insertId, title, name });
    } catch (err) {
      if (duplicate(err)) return error({ name: occupied });
      throw err;
    }
  }
  if (ctx.params.id !== undefined && body.id != null && idOf(ctx.params.id) !== idOf(body.id)) return invalid("组织 ID 不一致");
  const id = idOf(ctx.params.id ?? body.id);
  if (!id) return failure(400, 4000, "缺少必要参数: id");
  const [existing] = await rows(conn, "SELECT id,title,name FROM organization WHERE id=? FOR UPDATE", id);
  if (!existing) return failure(404, 4004, "组织不存在");
  if (Object.keys(errors).length) return error(errors);
  await write(conn, "UPDATE organization SET title=?,updated_at=? WHERE id=?", title, now(), id);
  return ok({ ...existing, title });
}

function campusIds(value: unknown): unknown {
  if (value == null || (typeof value === "string" && !value.trim())) return [];
  if (typeof value !== "string") return value;
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed)) return parsed;
  } catch { /* Existing callers can also send comma-separated identifiers. */ }
  return value.trim().split(",");
}

async function campusPassword(ctx: Context): Promise<Result> {
  const { conn, actorId, body } = ctx;
  const actorLevel = highestLevel(ctx.roles);
  if (actorLevel < 2) return denied();
  const org = idOf(body.organization_id);
  if (!org) return failure(422, 4220, "organization_id 必须为正整数");
  if (!(await rows(conn, "SELECT id FROM organization WHERE id=? LOCK IN SHARE MODE", org)).length) return failure(422, 4220, "组织不存在");
  if (actorLevel < 4 && !(await rows(conn,
    "SELECT user_id FROM user_organization WHERE user_id=? AND organization_id=? LOCK IN SHARE MODE", actorId, org)).length) {
    return failure(403, 2003, "不能管理非本组织账号");
  }
  const ids = campusIds(body.user_ids);
  if (!Array.isArray(ids)) return failure(422, 4220, "user_ids 必须为数组");
  if (!ids.every(idOf)) return failure(422, 4220, "user_ids 仅允许正整数");
  const requested = [...new Set(ids.map(Number))];
  const batch = requested.length !== 1 || ["batch", "bulk", "all"].includes(str(body.operation_scope).trim().toLowerCase());
  const selected = requested.length ? " AND u.id IN (?)" : "";
  const members = await rows(conn,
    `SELECT u.id,u.username,u.email FROM user u JOIN user_organization o ON o.user_id=u.id
      WHERE o.organization_id=? AND u.id<>?${selected} ORDER BY u.username,u.id FOR UPDATE`,
    org, actorId, ...(requested.length ? [requested] : []));
  const manageable = new Map<number, { user: RowDataPacket; level: number }>();
  for (const user of members) {
    const level = highestLevel(await directRoles(conn, user.id));
    if (level > 0 && level < (actorLevel === 4 ? 4 : 3)) manageable.set(+user.id, { user, level });
  }
  const skipped: Body[] = [];
  const targets: RowDataPacket[] = [];
  for (const id of requested.length ? requested : manageable.keys()) {
    const candidate = manageable.get(id);
    if (!candidate) return failure(403, 2003, "存在不可管理的目标账号", { data: { user_id: id } });
    if (batch && candidate.level !== 1) {
      skipped.push({ user_id: id, username: candidate.user.username, role: candidate.level === 3 ? "admin" : "manager",
        reason: "统一操作不处理 root/admin/manager 账号" });
    } else targets.push(candidate.user);
  }
  if (!targets.length) return failure(422, 4221, batch ? "统一操作没有可操作的普通用户" : "没有可操作的目标账号");
  const password = str(body.password);
  if (!password) return failure(422, 4220, "password 不能为空");
  const results: Body[] = [];
  const changed: number[] = [];
  for (const user of targets) {
    const errors = passwordErrors(password, { username: user.username, email: user.email });
    const result = { user_id: user.id, username: user.username };
    if (errors.length) {
      results.push({ ...result, success: false, message: "密码不符合要求", errors });
      continue;
    }
    const updated = await oneRow(conn, async () => {
      await write(conn, "UPDATE user SET password_hash=?,updated_at=? WHERE id=?", await hashLegacyPassword(password), now(), user.id);
      await ensureProfile(conn, user.id);
      return true;
    });
    if (updated) changed.push(user.id);
    results.push({ ...result, success: !!updated, message: updated ? "密码已更新" : "密码更新失败" });
  }
  return success({ code: 0, message: "ok", data: {
    success_count: changed.length, failed_count: results.length - changed.length,
    skipped_count: skipped.length, skipped_targets: skipped, results
  } }, changed);
}

const namedPermissions = new Map<string, string>([
  ["v1/plugin-user/create-user", "user-management.create-user"],
  ["v1/plugin-user/batch-create-users", "user-management.create-user"],
  ["v1/plugin-user/update-user", "user-management.update-user"],
  ["v1/plugin-user/delete-user", "user-management.delete-user"],
  ["v1/plugin-user/change-role", "user-management.change-role"],
  ["v1/organization/create", "organization.create"],
  ["v1/organization/update", "organization.update"],
  ["v1/organization/bind-user", "organization.bind-user"],
  ["v1/organization/unbind-user", "organization.bind-user"]
]);
const people = new Set(["v1/person/create", "v1/person/update", "v1/person/delete", "v1/person/auth"]);

// The caller authenticates the actor, starts the transaction, deduplicates
// commands, rolls back non-2xx outcomes and revokes sessions after commit.
export async function executeSharedCommand(conn: PoolConnection, req: Command): Promise<Result> {
  const { actorId, action, body } = req;
  try {
    if (!idOf(actorId)) return denied();
    const actor = await lockUser(conn, actorId);
    if (!actor || +actor.status !== 10) return httpError(401, "Your request was made with invalid credentials.");
    if (action === "v1/auth/touch") {
      if (body.id !== undefined && idOf(body.id) !== actorId) return denied();
      if (!actor.username?.trim()) return httpError(400, "save error");
      await write(conn, "UPDATE user SET updated_at=? WHERE id=?", now(), actorId);
      await ensureProfile(conn, actorId);
      return success({ success: true });
    }
    const roles = await directRoles(conn, actorId);
    const ctx: Context = { ...req, actor, roles, conn };
    if (action === "v1/user/update") return await updateProfile(ctx);
    if (req.device) return httpError(403, "Device SN sessions cannot create or change account credentials.");
    if (action === "v1/plugin-campus/password") return await campusPassword(ctx);
    const permission = namedPermissions.get(action);
    if (!permission && !people.has(action)) return httpError(404, "Not Found");
    if (!await authorizeSharedPermission(conn, actorId, action, permission)) return denied();
    if (action.startsWith("v1/organization/")) return await organization(ctx);
    if (permission === "user-management.create-user") return await createAccounts(ctx, action.endsWith("/batch-create-users"));
    return await modifyTarget(ctx);
  } catch (error) {
    if (duplicate(error)) return failure(409, 4002, "用户名或邮箱已存在");
    return failure(500, 5000, "用户管理操作失败");
  }
}
