import "reflect-metadata";
import { afterEach, describe, expect, it, vi } from "vitest";
import { IamService } from "../src/iam.service.js";
import { OidcController } from "../src/oidc.controller.js";
import { OidcService } from "../src/oidc.service.js";
import { PluginUserTemporaryAuthorizationService } from "../src/plugin-user-temporary-authorization.service.js";
import type { PluginUserTemporaryAuthorizationGrantInput } from "../src/plugin-user-temporary-authorization.repository.js";

function fixture(phase: "off" | "accounts" | "access") {
  vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", phase);
  vi.stubEnv("IDENTITY_IAM_ENABLED", "true");
  vi.stubEnv("IDENTITY_IAM_MODE", "readonly");
  for (const view of ["PLUGIN", "ROLE", "PERMISSION", "ORGANIZATION"]) vi.stubEnv("IDENTITY_IAM_" + view + "_VIEW_ENABLED", "true");
  vi.stubEnv("IDENTITY_IAM_AUTHZ_READ_MODE", "identity-primary");
  vi.stubEnv("IDENTITY_IAM_AUTHZ_ROLLOUT_MODE", "full");
  vi.stubEnv("IDENTITY_IAM_AUTHZ_POLICY_CHECKSUM", "a".repeat(64));
  const actor = { id: 12, username: "current", status: 10, roles: [] as string[], organizations: [] };
  const repo = { isConfigured: () => true, getPermissionPolicyCandidate: vi.fn() };
  const reader = { isConfigured: () => true, getUserById: vi.fn(async () => actor) };
  const jwt = { verifyAccessToken: () => ({ uid: 12, username: "old", roles: ["root"] }) };
  const iam = new IamService(repo as never, reader as never, jwt as never);
  const oidc = new OidcService({} as never, reader as never, {} as never, jwt as never, {} as never);
  return { actor, iam, oidc: new OidcController(oidc, jwt as never), repo };
}

describe("access after shared account changes", () => {
  afterEach(() => vi.unstubAllEnvs());

  it.each(["accounts", "access"] as const)("retains empty roles after revocation and rejects inactive accounts at %s", async phase => {
    const { actor, iam, oidc } = fixture(phase);
    await expect(iam.pluginVerifyToken("token")).resolves.toMatchObject({ valid: true, user: { roles: [] } });
    await expect(oidc.userinfo("Bearer token")).resolves.toMatchObject({ preferred_username: "current", roles: [] });
    actor.roles = ["manager"];
    await expect(iam.pluginMe("token")).resolves.toMatchObject({ roles: ["manager"] });
    actor.status = 0;
    for (const request of [() => iam.pluginMe("token"), () => iam.rolesView(12), () => iam.permissionsView(12),
      () => iam.organizationsView(12), () => oidc.userinfo("Bearer token")]) {
      await expect(request()).rejects.toMatchObject({ status: 401 });
    }
  });

  it("preserves the original response contract when shared writes are off", async () => {
    const { iam, oidc } = fixture("off");
    await expect(iam.pluginMe("token")).resolves.toMatchObject({ roles: ["root"] });
    await expect(oidc.userinfo("Bearer token")).resolves.toMatchObject({ preferred_username: "old", roles: ["root"] });
  });

  it("never selects a stale candidate rollout and routes access checks to the shared endpoint", async () => {
    const input = { subject: { legacyUserId: 12 }, permission: "user-management.view-user",
      legacyDecision: "deny", legacyPolicyVersion: "active" };
    const { iam, repo, actor } = fixture("accounts");
    expect(iam.authzReadiness()).toMatchObject({ readMode: "legacy", rollout: { mode: "off" } });
    await expect(iam.authzResolve(input)).resolves.toMatchObject({ outcome: { decision: "deny" } });
    actor.status = 0;
    await expect(iam.authzResolve({ ...input, legacyDecision: "allow" })).rejects.toMatchObject({ status: 401 });
    expect(repo.getPermissionPolicyCandidate).not.toHaveBeenCalled();
    const access = fixture("access");
    await expect(access.iam.authzResolve({ ...input, legacyDecision: "allow" })).rejects.toMatchObject({ status: 404 });
    expect(access.repo.getPermissionPolicyCandidate).not.toHaveBeenCalled();
  });

  it("refuses new temporary assignments after the switch but still revokes signed pre-switch grants", async () => {
    vi.stubEnv("IDENTITY_PLUGIN_USER_TEMP_AUTH_ENABLED", "true");
    vi.stubEnv("IDENTITY_PLUGIN_USER_TEMP_AUTH_INTERNAL_API_TOKEN", "disposable-internal-token");
    vi.stubEnv("IDENTITY_PLUGIN_USER_TEMP_AUTH_SIGNING_SECRET", "disposable-test-signing-secret-for-revocation");
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "off");
    const repository = {
      isConfigured: () => true,
      grant: vi.fn(async (input: PluginUserTemporaryAuthorizationGrantInput) => ({
        ...input, role: { role: input.role, assignmentExisted: false },
        routes: input.routes.map(route => ({ route, itemExisted: true, assignmentExisted: false }))
      })),
      revoke: vi.fn(async () => ({ removedRouteAssignments: 1, removedRouteItems: 0, removedRoleAssignments: 1 }))
    };
    const before = new PluginUserTemporaryAuthorizationService(repository as never);
    const request = { legacyUserId: 12, runKey: "shared-regression-temporary", role: "manager", ttlSeconds: 60 };
    const { grantToken } = await before.grant(request);
    vi.stubEnv("IDENTITY_SHARED_WRITE_PHASE", "accounts");
    const after = new PluginUserTemporaryAuthorizationService(repository as never);
    expect(after.readiness().grantEnabled).toBe(false);
    after.assertMutatingAccess("disposable-internal-token");
    await expect(after.grant(request)).rejects.toMatchObject({ status: 404 });
    expect(repository.grant).toHaveBeenCalledTimes(1);
    await expect(after.revoke({ grantToken })).resolves.toMatchObject({ revoked: true, legacyUserId: 12 });
    expect(repository.revoke).toHaveBeenCalledTimes(1);
  });
});
