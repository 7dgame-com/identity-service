import "reflect-metadata";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PluginUserPrimaryReadService } from "../src/plugin-user-primary-read.service.js";
import { PluginUserReadonlyController } from "../src/plugin-user-readonly.controller.js";

const header = { setHeader: vi.fn() };
const token = "Bearer current";
const eventsQuery = { organization_id: "7", start_at: "2026-09-25T00:00:00+08:00", end_at: "2026-09-27T00:00:00+08:00" };

function fixture(phase: "accounts" | "access") {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  vi.stubEnv("IDENTITY_PLUGIN_USER_READONLY_ENABLED", "true");
  vi.stubEnv("IDENTITY_LOGIN_AUDIT_ENABLED", "true");
  vi.stubEnv("IDENTITY_PLUGIN_USER_PRIMARY_READ_ENABLED", "true");
  vi.stubEnv("IDENTITY_PLUGIN_USER_PRIMARY_READ_MODE", "percentage");
  vi.stubEnv("IDENTITY_PLUGIN_USER_PRIMARY_READ_PERCENTAGE", "100");
  vi.stubEnv("IDENTITY_IAM_ROLE_WRITE_MODE", "identity-native");
  vi.stubEnv("IDENTITY_IAM_ROLE_WRITE_IDENTITY_NATIVE_EXECUTION_ENABLED", "true");
  const actor = { id: 9, status: 10, username: "current", roles: ["manager"], organizations: [{ id: 7 }] };
  const other = { id: 8, status: 10, username: "member", roles: ["user"], organizations: [{ id: 7 }] };
  const jwt = { verifyAccessToken: vi.fn(() => ({ uid: actor.id, username: "old", roles: ["root"] })) };
  const reader = {
    getUserById: vi.fn(async (id: number) => id === actor.id ? actor : id === other.id ? other : null),
    listManagedUsers: vi.fn(async () => ({ users: [other], page: 1, pageSize: 20, total: 1, totalPages: 1 })),
    listUserPermissions: vi.fn(async () => []),
    listOrganizationAuditMembers: vi.fn(async () => [actor, other])
  };
  const audit = {
    getUserAudit: vi.fn(async () => []),
    listOrganizationEvents: vi.fn(async () => ({ events: [], total: 0 }))
  };
  const repo = {
    isConfigured: vi.fn(() => true),
    getUserByLegacyId: vi.fn(),
    listAuditNativeRoles: vi.fn(),
    listOrganizationMembershipsShadow: vi.fn(),
    listOrganizationMembershipsShadowForUsers: vi.fn()
  };
  const shared = { authorize: vi.fn(async () => false) };
  const primary = new PluginUserPrimaryReadService(repo as never, reader as never);
  const controller = new PluginUserReadonlyController(
    reader as never, jwt as never, primary, audit as never, repo as never, shared as never
  );
  return { controller, actor, other, reader, repo, shared, audit };
}

describe("shared plugin-user authorization and readback", () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each(["accounts", "access"] as const)("denies a disabled operator at %s even with an old root credential", async phase => {
    const { controller, actor, reader } = fixture(phase);
    actor.status = 0;
    await expect(controller.users({}, header, token)).rejects.toMatchObject({ status: 401 });
    expect(reader.listManagedUsers).not.toHaveBeenCalled();
  });

  it("requires live management permission separately for detail and listing and never falls back", async () => {
    const { controller, shared, reader, repo } = fixture("access");
    await expect(controller.users({}, header, token)).rejects.toMatchObject({ status: 403 });
    expect(shared.authorize).toHaveBeenCalledWith(9, "v1/plugin-user/users", "user-management.list-users");
    expect(reader.listUserPermissions).not.toHaveBeenCalled();
    expect(reader.listManagedUsers).not.toHaveBeenCalled();
    shared.authorize.mockResolvedValueOnce(true);
    await expect(controller.users({ id: "8" }, header, token)).resolves.toMatchObject({ code: 0, data: { id: 8, roles: ["user"] } });
    expect(shared.authorize).toHaveBeenLastCalledWith(9, "v1/plugin-user/users", "user-management.view-user");
    await expect(controller.users({ id: "8" }, header, token)).rejects.toMatchObject({ status: 403 });
    expect(repo.isConfigured).not.toHaveBeenCalled();
  });

  it("returns live role and membership data after a change, without reading a stale candidate", async () => {
    const { controller, shared, actor, other, reader, repo } = fixture("accounts");
    await expect(controller.users({}, header, token)).resolves.toMatchObject({ data: [{ id: 8, organizations: [{ id: 7 }] }] });
    other.roles = ["manager"];
    other.organizations = [];
    await expect(controller.users({ id: "8" }, header, token)).resolves.toMatchObject({ data: { roles: ["manager"], organizations: [] } });
    actor.roles = [];
    await expect(controller.users({}, header, token)).rejects.toMatchObject({ status: 403 });
    expect(reader.listManagedUsers).toHaveBeenCalledTimes(1);
    expect(shared.authorize).not.toHaveBeenCalled();
    expect(repo.isConfigured).not.toHaveBeenCalled();
  });

  it("masks a demoted user's audit, enforces live organization scope and ignores stale candidate memberships", async () => {
    const { controller, actor, audit, shared, repo } = fixture("access");
    await expect(controller.userLoginAudit(token, "8", {})).rejects.toMatchObject({ status: 403 });
    await controller.userLoginAudit(token, "8", { organization_id: "7" });
    expect(audit.getUserAudit).toHaveBeenCalledWith(8, "masked");
    await controller.organizationLoginEvents(token, eventsQuery);
    expect(audit.listOrganizationEvents).toHaveBeenCalledTimes(1);
    expect(repo.listOrganizationMembershipsShadow).not.toHaveBeenCalled();
    expect(repo.listOrganizationMembershipsShadowForUsers).not.toHaveBeenCalled();
    expect(repo.listAuditNativeRoles).not.toHaveBeenCalled();
    expect(shared.authorize).not.toHaveBeenCalled();
    actor.organizations = [];
    await expect(controller.organizationLoginEvents(token, eventsQuery)).rejects.toMatchObject({ status: 403 });
    await expect(controller.userLoginAudit(token, "8", { organization_id: "7" })).rejects.toMatchObject({ status: 403 });
    expect(audit.listOrganizationEvents).toHaveBeenCalledTimes(1);
    expect(audit.getUserAudit).toHaveBeenCalledTimes(1);
  });
});
