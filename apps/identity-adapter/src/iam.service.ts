import { createHash, randomUUID } from "node:crypto";
import {
  BadRequestException,
  Injectable,
  Logger,
  NotFoundException,
  OnApplicationBootstrap,
  ServiceUnavailableException,
  UnauthorizedException
} from "@nestjs/common";
import { z } from "zod";
import { loadConfig } from "./config.js";
import { decideIamAuthorization, decideIamAuthzRead, iamAuthzReadiness } from "./iam-authz-read-control.js";
import { IamReconciliationItemInput, IamReconciliationRunRow, IamRepository } from "./iam.repository.js";
import { reconciliationCounts, reconciliationPassed } from "./iam-reconciliation-result.js";
import { calculateEffectivePermissions, compilePermissionPolicy, createIamPermissionPolicySnapshot } from "./iam-permission-model.js";
import { JwtIssuerService, VerifiedAccessToken } from "./jwt-issuer.service.js";
import { LegacyIdentityReader, LegacyUserReadModel } from "./legacy-identity.reader.js";
import { sanitizeMetadata } from "./login-audit.service.js";

type IamViewScope = "user" | "role" | "permission" | "organization" | "plugin";
type IamReconciliationScope = IamViewScope;

const reconciliationScopes = ["user", "role", "permission", "organization", "plugin"] as const;
const rolePermissionMaterializationScopes = ["role", "organization"] as const;
const reconciliationSchema = z.object({
  dryRun: z.boolean().optional(),
  runKey: z.string().min(8).max(160).optional(),
  scopes: z.array(z.enum(reconciliationScopes)).min(1).optional(),
  legacyUserIds: z.array(z.number().int().positive()).min(1).max(100).optional(),
  afterLegacyUserId: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(5000).optional(),
  applyShadow: z.boolean().optional()
});

const permissionModelImportSchema = z.object({
  apply: z.boolean().optional().default(false),
  expectedChecksum: z.string().regex(/^[a-f0-9]{64}$/).optional(),
  afterLegacyUserId: z.number().int().min(0).optional(),
  limit: z.number().int().min(1).max(5000).optional()
});

const iamAuthzDecisionSchema = z.object({
  requestKey: z.string().trim().min(1).max(160).optional(),
  permission: z.string().trim().min(1).max(256),
  resourceType: z.enum(["api", "route", "plugin"]).optional(),
  subject: z
    .object({
      legacyUserId: z.number().int().positive().optional(),
      username: z.string().trim().min(1).max(128).optional(),
      identityUserId: z.string().trim().min(1).max(160).optional(),
      subject: z.string().trim().min(1).max(160).optional()
    })
    .refine(
      (subject) =>
        subject.legacyUserId !== undefined ||
        subject.username !== undefined ||
        subject.identityUserId !== undefined ||
        subject.subject !== undefined,
      "At least one stable IAM subject identifier is required."
    ),
  legacyDecision: z.enum(["allow", "deny"]),
  legacyPolicyVersion: z.string().trim().min(1).max(160).optional(),
  identityDecision: z.enum(["allow", "deny"]).optional(),
  identityPolicyVersion: z.string().trim().min(1).max(160).optional(),
  identityErrorCode: z.string().trim().min(1).max(160).optional()
});

const iamAuthzResolveSchema = iamAuthzDecisionSchema
  .omit({ identityDecision: true, identityPolicyVersion: true, identityErrorCode: true })
  .extend({
    legacyPolicyVersion: z.string().trim().min(1).max(160)
  });

type IamReconciliationInput = z.infer<typeof reconciliationSchema>;
type IamPermissionModelImportInput = z.infer<typeof permissionModelImportSchema>;
type IamAuthzDecisionInput = z.infer<typeof iamAuthzDecisionSchema>;
type IamAuthzResolveInput = z.infer<typeof iamAuthzResolveSchema>;

@Injectable()
export class IamService implements OnApplicationBootstrap {
  private readonly config = loadConfig();
  // Shared writes no longer maintain the old IAM candidates. A leftover
  // percentage rollout must never select them for a runtime authorization.
  private readonly authzConfig = this.config.sharedWritePhase === "off"
    ? this.config.iam
    : { ...this.config.iam, authzReadMode: "legacy" as const, authzRolloutMode: "off" as const };

  constructor(
    private readonly repository: IamRepository,
    private readonly legacyReader: LegacyIdentityReader,
    private readonly jwtIssuer: JwtIssuerService
  ) {}

  async onApplicationBootstrap() {
    if (this.config.iam.schemaAutoEnsureEnabled) {
      await this.ensureSchema();
    }
  }

  async readiness() {
    const { iam } = this.config;

    return {
      enabled: iam.enabled,
      mode: iam.mode,
      fallbackEnabled: iam.fallbackEnabled,
      schemaAutoEnsureEnabled: iam.schemaAutoEnsureEnabled,
      reconciliationEnabled: iam.reconciliationEnabled,
      reconciliationBatchSize: iam.reconciliationBatchSize,
      rolePermissionMaterialization: {
        enabled: iam.rolePermissionMaterializationEnabled,
        maxBatchSize: iam.rolePermissionMaterializationMaxBatchSize,
        allowedScopes: rolePermissionMaterializationScopes
      },
      permissionModelImportEnabled: iam.permissionModelImportEnabled,
      authzRead: iamAuthzReadiness(this.authzConfig),
      identityRepositoryConfigured: this.repository.isConfigured(),
      legacyReaderConfigured: this.legacyReader.isConfigured(),
      identityDatabase: await this.repository.health(),
      diagnostics: await this.repository.diagnostics(),
      views: {
        user: iam.userViewEnabled,
        role: iam.roleViewEnabled,
        permission: iam.permissionViewEnabled,
        organization: iam.organizationViewEnabled,
        plugin: iam.pluginViewEnabled
      },
      writes: {
        profile: iam.profileWriteMode,
        role: iam.roleWriteMode,
        organization: iam.organizationWriteMode,
        pluginUser: iam.pluginUserWriteMode
      },
      reconciliationSafetyGate: {
        p0BlocksCutover: true,
        p1BlocksCutover: true,
        requiredBeforeIdentityPrimary: true,
        supportedScopes: reconciliationScopes
      }
    };
  }

  authzReadiness() {
    return {
      capability: "iam-authz-read",
      nonUserFacing: true,
      ...iamAuthzReadiness(this.authzConfig)
    };
  }

  authzReadDecision(rawInput: unknown) {
    const input = this.parseAuthzDecisionInput(rawInput);
    return {
      capability: "iam-authz-read",
      nonUserFacing: true,
      ...decideIamAuthorization(this.authzConfig, input)
    };
  }

  async authzResolve(rawInput: unknown) {
    const input = this.parseAuthzResolveInput(rawInput);
    if (this.config.sharedWritePhase === "access") {
      // The old request carries a caller decision and no exact route. Require
      // the authenticated route + permission contract on the shared endpoint.
      throw new NotFoundException({ code: "IAM_AUTHZ_SHARED_ROUTE_REQUIRED", message: "Use shared user authorization." });
    }
    if (this.config.sharedWritePhase === "accounts") {
      if (!input.subject.legacyUserId) throw new UnauthorizedException();
      await this.requireLegacyUser(input.subject.legacyUserId, true);
    }
    const selection = decideIamAuthzRead(this.authzConfig, input.subject);

    if (selection.sourceOfTruth === "legacy" && !selection.compareIdentity) {
      return {
        capability: "iam-authz-read",
        nonUserFacing: true,
        runtimeRouteDecision: true,
        ...decideIamAuthorization(this.authzConfig, input)
      };
    }

    const checksum = this.config.iam.authzPolicyChecksum;
    if (!checksum || !/^[a-f0-9]{64}$/.test(checksum)) {
      return this.authzResolveWithReadError(input, "IAM_AUTHZ_POLICY_CHECKSUM_NOT_CONFIGURED");
    }
    if (!input.subject.legacyUserId) {
      return this.authzResolveWithReadError(input, "IAM_AUTHZ_LEGACY_USER_ID_REQUIRED");
    }

    try {
      const candidate = await this.permissionCandidateView(input.subject.legacyUserId, checksum);
      const permissionNames = candidate.permissions.map((permission) => permission.name);
      return {
        capability: "iam-authz-read",
        nonUserFacing: true,
        runtimeRouteDecision: true,
        ...decideIamAuthorization(this.authzConfig, {
          ...input,
          identityDecision: permissionNames.includes(input.permission) ? "allow" : "deny",
          identityPolicyVersion: candidate.policyChecksum
        })
      };
    } catch (error) {
      return this.authzResolveWithReadError(input, safeIamAuthzReadErrorCode(error));
    }
  }

  async ensureSchema() {
    if (!this.repository.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is not configured for IAM schema bootstrap."
      });
    }

    await this.repository.ensureSchema();

    return {
      identityDatabase: await this.repository.health(),
      diagnostics: await this.repository.diagnostics(),
      nonUserFacing: true
    };
  }

  async userView(legacyUserId: number) {
    this.assertViewEnabled("user");
    const legacyUser = await this.requireLegacyUser(legacyUserId);
    const identity = await this.repository.getIdentityUserByLegacyId(legacyUserId);
    const identityUserId = identity?.id ?? `legacy:${legacyUserId}`;
    const subjects = identity ? await this.repository.listSubjectMaps(identity.id) : [];

    return {
      identityUserId,
      legacyUserId,
      keycloakSubject: identity?.keycloakSubject ?? null,
      username: legacyUser.username,
      email: legacyUser.email,
      status: normalizeLegacyStatus(legacyUser.status),
      profile: {
        nickname: legacyUser.nickname,
        emailVerifiedAt: legacyUser.emailVerifiedAt,
        createdAt: legacyUser.createdAt,
        updatedAt: legacyUser.updatedAt,
        userInfo: legacyUser.userInfo
      },
      subjects: subjects.length > 0 ? subjects : derivedLegacySubject(identityUserId, legacyUserId),
      source: {
        profile: "legacy",
        identityMap: identity ? "identity-db" : "derived"
      }
    };
  }

  async rolesView(legacyUserId: number) {
    this.assertViewEnabled("role");
    const legacyUser = await this.requireLegacyUser(legacyUserId, true);
    const shadow = await this.repository.listRoleAssignmentsShadow(legacyUserId);

    return {
      legacyUserId,
      identityUserId: shadow.find((row) => row.identityUserId)?.identityUserId ?? `legacy:${legacyUserId}`,
      roles: legacyUser.roles.map((name) => ({
        name,
        source: "legacy-yii-rbac"
      })),
      shadow,
      source: {
        roles: "legacy",
        shadow: this.repository.isConfigured() ? "identity-db" : "not_configured"
      }
    };
  }

  async permissionsView(legacyUserId: number) {
    this.assertViewEnabled("permission");
    await this.requireLegacyUser(legacyUserId, true);
    const permissions = await this.legacyReader.listUserPermissions(legacyUserId);

    return {
      legacyUserId,
      identityUserId: `legacy:${legacyUserId}`,
      permissions: permissions.map((permission) => ({
        name: permission.name,
        description: permission.description,
        source: permission.source === "direct" ? "legacy-yii-rbac-direct" : "legacy-yii-rbac-role-child"
      })),
      source: {
        permissions: "legacy"
      }
    };
  }

  async permissionModelPreview() {
    if (!this.legacyReader.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "LEGACY_IAM_SOURCE_NOT_CONFIGURED",
        message: "Legacy IAM source is not configured for permission model preview."
      });
    }

    const legacyPolicy = await this.legacyReader.readRbacPolicySnapshot();
    const candidate = createIamPermissionPolicySnapshot(legacyPolicy);

    return {
      source: "legacy-yii-rbac",
      mode: "preview",
      writesApplied: false,
      candidate: {
        checksum: candidate.checksum,
        roleCount: candidate.roles.length,
        permissionCount: candidate.permissions.length,
        relationCount: candidate.relations.length
      },
      safety: {
        legacyRemainsAuthoritative: true,
        identityPrimaryAuthorizationEnabled: false,
        importApplyEnabled: false
      },
      nextRecommendedAction: "review_candidate_then_prepare_develop_import_operator_packet"
    };
  }

  async importPermissionModel(rawInput: unknown) {
    if (!this.legacyReader.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "LEGACY_IAM_SOURCE_NOT_CONFIGURED",
        message: "Legacy IAM source is not configured for permission model import."
      });
    }
    if (!this.repository.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is not configured for permission model import."
      });
    }

    const input = this.parsePermissionModelImportInput(rawInput);
    const limit = input.limit ?? this.config.iam.reconciliationBatchSize;
    const { policy, ids, subjects } = await this.legacyReader.withRbacSnapshot(async view => {
      const policy = createIamPermissionPolicySnapshot(await view.policy());
      this.checkPermissionImport(input, policy.checksum);
      const ids = await view.userIds({ afterId: input.afterLegacyUserId ?? 0, limit });
      return { policy, ids, subjects: await view.subjects(ids) };
    });

    const evaluate = compilePermissionPolicy(policy);
    const comparisons = ids.map(id => {
      const assignments = subjects.assignmentsFor(id);
      const candidate = evaluate(assignments.map(assignment => assignment.name));
      const legacyPermissions = normalizeSet(subjects.permissionsFor(id).map(permission => permission.name));
      const candidatePermissions = normalizeSet(candidate.permissions);
      return {
        id,
        assignments,
        unknownAssignments: candidate.unknownAssignments,
        matchesLegacy: JSON.stringify(legacyPermissions) === JSON.stringify(candidatePermissions)
      };
    });

    if (input.apply) {
      await this.repository.upsertPermissionPolicyCandidate(policy, "legacy-import-candidate");
      for (const comparison of comparisons) {
        await this.repository.replaceSubjectAssignments({
          identityUserId: identityUserIdForLegacy(comparison.id),
          legacyUserId: comparison.id,
          policyChecksum: policy.checksum,
          assignments: comparison.assignments.map((assignment) => ({
            itemName: assignment.name,
            itemType: assignment.type
          })),
          source: "legacy-import-candidate"
        });
      }
    }

    const mismatchCount = comparisons.filter((comparison) => !comparison.matchesLegacy).length;
    const unknownAssignmentCount = comparisons.reduce((count, comparison) => count + comparison.unknownAssignments.length, 0);
    return {
      mode: input.apply ? "candidate-import" : "dry-run",
      writesApplied: input.apply,
      candidate: {
        checksum: policy.checksum,
        roleCount: policy.roles.length,
        permissionCount: policy.permissions.length,
        relationCount: policy.relations.length
      },
      batch: {
        requestedLimit: limit,
        afterLegacyUserId: input.afterLegacyUserId ?? 0,
        sampledLegacyUserIds: ids,
        nextAfterLegacyUserId: ids.length === limit ? ids.at(-1) ?? null : null
      },
      summary: {
        sampledUsers: comparisons.length,
        mismatchCount,
        unknownAssignmentCount,
        subjectAssignmentWriteCount: input.apply
          ? comparisons.reduce((count, comparison) => count + comparison.assignments.length, 0)
          : 0
      },
      safety: {
        candidateOnly: true,
        legacyRemainsAuthoritative: true,
        identityPrimaryAuthorizationEnabled: false,
        rootMutationAllowed: false
      },
      nextRecommendedAction: input.apply
        ? "run_develop_permission_candidate_shadow_compare"
        : "review_checksum_then_request_candidate_import_window"
    };
  }

  private checkPermissionImport(input: IamPermissionModelImportInput, checksum: string) {
    if (input.apply && !input.expectedChecksum) {
      throw new BadRequestException({
        code: "IAM_PERMISSION_MODEL_CHECKSUM_REQUIRED",
        message: "expectedChecksum is required before applying an IAM permission model candidate."
      });
    }
    if (input.expectedChecksum && input.expectedChecksum !== checksum) {
      throw new BadRequestException({
        code: "IAM_PERMISSION_MODEL_CHECKSUM_MISMATCH",
        message: "The IAM permission model changed since the expected checksum was recorded."
      });
    }
    if (input.apply && !this.config.iam.permissionModelImportEnabled) {
      throw new NotFoundException({
        code: "IDENTITY_IAM_PERMISSION_MODEL_IMPORT_DISABLED",
        message: "IAM permission model candidate import is disabled."
      });
    }
  }

  async permissionCandidateView(legacyUserId: number, checksum: string) {
    if (!this.repository.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is not configured for permission candidate view."
      });
    }

    const policy = await this.repository.getPermissionPolicyCandidate(checksum);
    if (!policy) {
      throw new NotFoundException({
        code: "IAM_PERMISSION_CANDIDATE_NOT_FOUND",
        message: "IAM permission candidate is not available for the requested checksum."
      });
    }

    const identityUserId = identityUserIdForLegacy(legacyUserId);
    const assignments = await this.repository.listSubjectAssignments(identityUserId, checksum);
    const effective = calculateEffectivePermissions(
      policy,
      assignments.map((assignment) => assignment.itemName)
    );
    if (effective.unknownAssignments.length > 0) {
      throw new ServiceUnavailableException({
        code: "IAM_PERMISSION_CANDIDATE_INVALID_ASSIGNMENT",
        message: "IAM permission candidate contains an unknown assignment and cannot be used."
      });
    }

    return {
      legacyUserId,
      identityUserId,
      policyChecksum: checksum,
      permissions: effective.permissions.map((name) => ({ name, source: "identity-db-candidate" })),
      source: {
        policy: "identity-db-candidate",
        assignments: "identity-db-candidate",
        legacyRead: false
      },
      safety: {
        candidateOnly: true,
        legacyRemainsAuthoritative: true,
        authorizationDecisionChanged: false
      }
    };
  }

  async organizationsView(legacyUserId: number) {
    this.assertViewEnabled("organization");
    const legacyUser = await this.requireLegacyUser(legacyUserId, true);
    const shadow = await this.repository.listOrganizationMembershipsShadow(legacyUserId);

    return {
      legacyUserId,
      identityUserId: shadow.find((row) => row.identityUserId)?.identityUserId ?? `legacy:${legacyUserId}`,
      organizations: legacyUser.organizations.map((organization) => ({
        ...organization,
        source: "legacy"
      })),
      shadow,
      source: {
        organizations: "legacy",
        shadow: this.repository.isConfigured() ? "identity-db" : "not_configured"
      }
    };
  }

  async pluginVerifyToken(token: string | null | undefined) {
    this.assertViewEnabled("plugin");
    const claims = this.verifyToken(token);
    const user = await this.requireLegacyUser(claims.uid, true);

    return {
      valid: true,
      user: pluginUserShape(user, claims, this.config.sharedWritePhase === "off"),
      source: {
        token: "identity-jwt",
        profile: "legacy"
      }
    };
  }

  async pluginMe(token: string | null | undefined) {
    const verified = await this.pluginVerifyToken(token);
    return verified.user;
  }

  async reconcile(rawInput: unknown) {
    const input = this.parseReconciliationInput(rawInput);
    const dryRun = input.dryRun ?? true;
    const applyShadow = input.applyShadow ?? !dryRun;
    if (!this.repository.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is not configured for IAM reconciliation."
      });
    }
    if (!this.legacyReader.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "LEGACY_IAM_SOURCE_NOT_CONFIGURED",
        message: "Legacy IAM source is not configured for IAM reconciliation."
      });
    }
    if (!dryRun && !this.config.iam.reconciliationEnabled) {
      throw new NotFoundException({
        code: "IDENTITY_IAM_RECONCILIATION_DISABLED",
        message: "Identity IAM shadow reconciliation is disabled."
      });
    }

    const scopes = input.scopes ?? [...reconciliationScopes];
    const limit = input.limit ?? this.config.iam.reconciliationBatchSize;
    if (!dryRun && scopes.some((scope) => rolePermissionMaterializationScopes.includes(scope as "role" | "organization"))) {
      this.assertRolePermissionMaterializationAllowed(input, scopes, limit, applyShadow);
    }
    const runKey = input.runKey ?? `iam-reconciliation:${randomUUID()}`;
    const users = await this.loadReconciliationUsers(input, limit);
    const batch = this.reconciliationBatchMetadata(input, users, limit);
    const mode = dryRun ? "dry-run" : "shadow";
    const audit = { dryRun, applyShadow, scopes, limit, batch };
    const attempt = dryRun ? null : await this.repository.createReconciliationRun({
      runKey,
      scope: scopes.join(","),
      mode,
      metadata: this.runMetadata({ ...audit, userCount: users.length })
    });

    const progress = { shadowWriteCount: 0 };
    let stage = "shadow";
    let items: IamReconciliationItemInput[] = [];
    let counts = reconciliationCounts(summarizeItems(items));
    const finish = (status: "succeeded" | "failed", details: Record<string, unknown>) => {
      if (!attempt) return;
      return this.repository.finishReconciliationRun({
        runKey, status, sampleCount: users.length,
        mismatchCount: counts.mismatchCount, p0Count: counts.p0Count, p1Count: counts.p1Count,
        metadata: this.runMetadata({ ...audit, ...progress, ...details })
      }, attempt, status === "succeeded" ? items : []);
    };

    try {
      if (!dryRun && applyShadow) await this.applyShadow(users, scopes, progress);
      stage = "comparison";
      items = await this.collectReconciliationItems(runKey, users, scopes);
      counts = reconciliationCounts(summarizeItems(items));
      stage = "result";
      await finish("succeeded", { safetyGatePassed: counts.p0Count === 0 && counts.p1Count === 0 });
    } catch (error) {
      try {
        await finish("failed", { error: stage + "_failed" });
      } catch {
        // Neither a private SQL message nor the caller's data belongs in the report.
        Logger.error("Unable to mark IAM reconciliation as failed", IamService.name);
      }
      throw error;
    }

    return {
      runKey,
      mode,
      dryRun,
      applyShadow: !dryRun && applyShadow,
      reconciliationEnabled: this.config.iam.reconciliationEnabled,
      scopes,
      summary: {
        sampledUsers: users.length,
        ...counts,
        ...progress
      },
      batch,
      safetyGate: {
        passed: counts.p0Count === 0 && counts.p1Count === 0,
        p0BlocksCutover: true,
        p1BlocksCutover: true
      },
      items: dryRun ? redactItemsForResponse(items) : undefined,
      nonUserFacing: true
    };
  }

  async reconciliationReport(runKey: string) {
    this.assertConfiguredForReport();
    const report = await this.repository.readReconciliationReport(runKey);
    if (!report) {
      throw new NotFoundException({
        code: "IAM_RECONCILIATION_RUN_NOT_FOUND",
        message: "IAM reconciliation run was not found."
      });
    }

    const { run, items, summary } = report;
    return {
      run,
      summary: reconciliationCounts(summary ?? { p0: 0, p1: 0, p2: 0, info: 0 }),
      safetyGate: {
        passed: reconciliationPassed(run, summary),
        p0BlocksCutover: true,
        p1BlocksCutover: true
      },
      items: redactItemsForResponse(items)
    };
  }

  async reconciliationStatus() {
    const { iam, usageBilling } = this.config;
    const diagnostics = await this.repository.diagnostics();
    const { runs: recentRuns, summary: lastSucceededSummary } = this.repository.isConfigured()
      ? await this.repository.readReconciliationHistory()
      : { runs: [], summary: null };
    const lastSucceededRun = recentRuns.find((run) => run.status === "succeeded") ?? null;
    const tables = diagnostics.tables && typeof diagnostics.tables === "object" ? (diagnostics.tables as Record<string, unknown>) : {};
    const requiredTables = [
      "identity_users",
      "identity_subject_maps",
      "identity_role_assignments_shadow",
      "identity_organization_memberships_shadow",
      "iam_reconciliation_runs",
      "iam_reconciliation_items"
    ];
    const missingTables = requiredTables.filter((table) => tables[table] !== true);
    const writeModes = {
      profile: iam.profileWriteMode,
      role: iam.roleWriteMode,
      organization: iam.organizationWriteMode,
      pluginUser: iam.pluginUserWriteMode
    };
    const writeModesDisabled = Object.values(writeModes).every((mode) => mode === "disabled");
    const blockers: string[] = [];

    if (!iam.enabled || iam.mode === "disabled") {
      blockers.push("iam_disabled");
    }
    if (iam.mode === "identity-primary") {
      blockers.push("identity_primary_forbidden_in_phase_7");
    }
    if (!this.repository.isConfigured()) {
      blockers.push("identity_database_not_configured");
    }
    if (!this.legacyReader.isConfigured()) {
      blockers.push("legacy_reader_not_configured");
    }
    if (missingTables.length > 0) {
      blockers.push("identity_schema_not_ready");
    }
    if (!writeModesDisabled) {
      blockers.push("iam_write_modes_must_stay_disabled");
    }
    if (!usageBilling.dryRun) {
      blockers.push("usage_billing_must_stay_dry_run");
    }
    if (!lastSucceededRun) {
      blockers.push("no_succeeded_reconciliation_baseline");
    }
    if (lastSucceededRun && (lastSucceededRun.p0Count > 0 || (lastSucceededSummary?.p0 ?? 0) > 0)) {
      blockers.push("p0_mismatches_block_cutover");
    }
    if (lastSucceededRun && (lastSucceededRun.p1Count > 0 || (lastSucceededSummary?.p1 ?? 0) > 0)) {
      blockers.push("p1_mismatches_block_cutover");
    }

    const schemaReady = missingTables.length === 0;
    const canRunDryRun =
      iam.enabled &&
      iam.mode !== "disabled" &&
      iam.mode !== "identity-primary" &&
      this.repository.isConfigured() &&
      this.legacyReader.isConfigured() &&
      schemaReady;
    const canApplyShadow = canRunDryRun && iam.reconciliationEnabled && writeModesDisabled;
    const baselinePassed = Boolean(lastSucceededRun && reconciliationPassed(lastSucceededRun, lastSucceededSummary));

    return {
      stage: "7",
      capability: "identity-iam-data-reconciliation",
      nonUserFacing: true,
      readiness: {
        enabled: iam.enabled,
        mode: iam.mode,
        reconciliationEnabled: iam.reconciliationEnabled,
        reconciliationBatchSize: iam.reconciliationBatchSize,
        schemaAutoEnsureEnabled: iam.schemaAutoEnsureEnabled,
        identityRepositoryConfigured: this.repository.isConfigured(),
        legacyReaderConfigured: this.legacyReader.isConfigured(),
        schemaReady,
        missingTables,
        writeModes,
        writeModesDisabled,
        usageBillingDryRun: usageBilling.dryRun
      },
      rolePermissionMaterialization: this.rolePermissionMaterializationReadiness(canRunDryRun),
      safetyGate: {
        passed: blockers.length === 0 && baselinePassed,
        baselinePassed,
        p0BlocksCutover: true,
        p1BlocksCutover: true,
        canRunDryRun,
        canApplyShadow,
        canCutoverIdentityPrimary: false
      },
      blockers,
      lastSucceededRun: lastSucceededRun
        ? this.reconciliationRunStatus(lastSucceededRun, lastSucceededSummary, true)
        : null,
      recentRuns: recentRuns.map((run) => this.reconciliationRunStatus(run, run === lastSucceededRun ? lastSucceededSummary : undefined)),
      nextRecommendedAction: nextRecommendedAction(blockers, canApplyShadow)
    };
  }

  private assertViewEnabled(scope: IamViewScope): void {
    const { iam } = this.config;
    if (!iam.enabled || iam.mode === "disabled") {
      throw new NotFoundException({
        code: "IDENTITY_IAM_DISABLED",
        message: "Identity IAM readonly view is disabled."
      });
    }

    const enabledByScope: Record<IamViewScope, boolean> = {
      user: iam.userViewEnabled,
      role: iam.roleViewEnabled,
      permission: iam.permissionViewEnabled,
      organization: iam.organizationViewEnabled,
      plugin: iam.pluginViewEnabled
    };

    if (!enabledByScope[scope]) {
      throw new NotFoundException({
        code: "IDENTITY_IAM_VIEW_DISABLED",
        message: `Identity IAM ${scope} view is disabled.`
      });
    }
  }

  private async requireLegacyUser(legacyUserId: number, requireActive = false): Promise<LegacyUserReadModel> {
    if (!this.legacyReader.isConfigured() && !this.config.iam.fallbackEnabled) {
      throw new ServiceUnavailableException({
        code: "LEGACY_IAM_SOURCE_NOT_CONFIGURED",
        message: "Legacy IAM source is not configured and fallback is disabled."
      });
    }

    const user = await this.legacyReader.getUserById(legacyUserId);
    if (!user) {
      throw new NotFoundException({
        code: "IAM_USER_NOT_FOUND",
        message: "IAM user was not found in the current legacy source."
      });
    }

    if (requireActive && this.config.sharedWritePhase !== "off" && user.status !== 10) {
      throw new UnauthorizedException({ code: "IAM_USER_INACTIVE", message: "User account is inactive." });
    }
    return user;
  }

  private parseReconciliationInput(rawInput: unknown): IamReconciliationInput {
    const parsed = reconciliationSchema.safeParse(rawInput ?? {});
    if (!parsed.success) {
      throw new BadRequestException({
        code: "INVALID_IAM_RECONCILIATION_PAYLOAD",
        message: "IAM reconciliation payload is invalid.",
        details: parsed.error.flatten()
      });
    }

    return parsed.data;
  }

  private parseAuthzDecisionInput(rawInput: unknown): IamAuthzDecisionInput {
    const parsed = iamAuthzDecisionSchema.safeParse(rawInput ?? {});
    if (!parsed.success) {
      throw new BadRequestException({
        code: "INVALID_IAM_AUTHZ_DECISION_PAYLOAD",
        message: "IAM authorization read decision payload is invalid.",
        details: parsed.error.flatten()
      });
    }

    return parsed.data;
  }

  private parseAuthzResolveInput(rawInput: unknown): IamAuthzResolveInput {
    const parsed = iamAuthzResolveSchema.safeParse(rawInput ?? {});
    if (!parsed.success) {
      throw new BadRequestException({
        code: "INVALID_IAM_AUTHZ_RESOLVE_PAYLOAD",
        message: "IAM authorization runtime resolve payload is invalid.",
        details: parsed.error.flatten()
      });
    }

    return parsed.data;
  }

  private authzResolveWithReadError(input: IamAuthzResolveInput, identityErrorCode: string) {
    return {
      capability: "iam-authz-read",
      nonUserFacing: true,
      runtimeRouteDecision: true,
      ...decideIamAuthorization(this.authzConfig, {
        ...input,
        identityErrorCode
      })
    };
  }

  private assertRolePermissionMaterializationAllowed(
    input: IamReconciliationInput,
    scopes: IamReconciliationScope[],
    limit: number,
    applyShadow: boolean
  ): void {
    const { iam } = this.config;
    if (!iam.rolePermissionMaterializationEnabled) {
      throw new NotFoundException({
        code: "IDENTITY_IAM_ROLE_PERMISSION_MATERIALIZATION_DISABLED",
        message: "Role and organization shadow materialization is disabled."
      });
    }
    if (iam.mode !== "readonly") {
      throw new BadRequestException({
        code: "IDENTITY_IAM_ROLE_PERMISSION_MATERIALIZATION_REQUIRES_READONLY",
        message: "Role and organization shadow materialization requires IAM readonly mode."
      });
    }
    if (iam.roleWriteMode !== "disabled" || iam.organizationWriteMode !== "disabled") {
      throw new BadRequestException({
        code: "IDENTITY_IAM_ROLE_PERMISSION_MATERIALIZATION_REQUIRES_WRITES_DISABLED",
        message: "Role and organization write modes must be disabled during shadow materialization."
      });
    }
    if (!applyShadow || scopes.some((scope) => !rolePermissionMaterializationScopes.includes(scope as "role" | "organization"))) {
      throw new BadRequestException({
        code: "IDENTITY_IAM_ROLE_PERMISSION_MATERIALIZATION_SCOPE_FORBIDDEN",
        message: "Role and organization shadow materialization only supports apply-shadow for role and organization scopes."
      });
    }
    if (limit > iam.rolePermissionMaterializationMaxBatchSize || (input.legacyUserIds?.length ?? 0) > iam.rolePermissionMaterializationMaxBatchSize) {
      throw new BadRequestException({
        code: "IDENTITY_IAM_ROLE_PERMISSION_MATERIALIZATION_BATCH_TOO_LARGE",
        message: "Role and organization shadow materialization exceeds the configured maximum batch size."
      });
    }
  }

  private rolePermissionMaterializationReadiness(canRunDryRun: boolean) {
    const { iam } = this.config;
    const blockers: string[] = [];
    if (!canRunDryRun) {
      blockers.push("iam_or_data_sources_not_ready");
    }
    if (!iam.reconciliationEnabled) {
      blockers.push("reconciliation_disabled");
    }
    if (!iam.rolePermissionMaterializationEnabled) {
      blockers.push("role_permission_materialization_disabled");
    }
    if (iam.mode !== "readonly") {
      blockers.push("iam_must_stay_readonly");
    }
    if (iam.roleWriteMode !== "disabled") {
      blockers.push("role_write_must_stay_disabled");
    }
    if (iam.organizationWriteMode !== "disabled") {
      blockers.push("organization_write_must_stay_disabled");
    }

    return {
      enabled: iam.rolePermissionMaterializationEnabled,
      maxBatchSize: iam.rolePermissionMaterializationMaxBatchSize,
      allowedScopes: rolePermissionMaterializationScopes,
      canApply: blockers.length === 0,
      blockers
    };
  }

  private parsePermissionModelImportInput(rawInput: unknown): IamPermissionModelImportInput {
    const parsed = permissionModelImportSchema.safeParse(rawInput ?? {});
    if (!parsed.success) {
      throw new BadRequestException({
        code: "INVALID_IAM_PERMISSION_MODEL_IMPORT_PAYLOAD",
        message: "IAM permission model import payload is invalid.",
        details: parsed.error.flatten()
      });
    }
    return parsed.data;
  }

  private async loadReconciliationUsers(input: IamReconciliationInput, limit: number): Promise<LegacyUserReadModel[]> {
    if (input.legacyUserIds?.length) {
      const users = await Promise.all(input.legacyUserIds.map((id) => this.requireLegacyUser(id)));
      return users;
    }

    return this.legacyReader.listUsers({
      afterId: input.afterLegacyUserId ?? 0,
      limit
    });
  }

  private async applyShadow(
    users: LegacyUserReadModel[],
    scopes: IamReconciliationScope[],
    progress: { shadowWriteCount: number }
  ): Promise<void> {
    for (const user of users) {
      const identityUserId = identityUserIdForLegacy(user.id);

      if (scopes.some((scope) => ["user", "role", "organization", "plugin"].includes(scope))) {
        await this.repository.upsertIdentityUserShadow({
          identityUserId,
          legacyUserId: user.id,
          username: user.username,
          email: user.email,
          status: normalizeLegacyStatus(user.status),
          metadata: sanitizeMetadata({
            source: "iam-reconciliation",
            legacyNickname: user.nickname,
            legacyEmailVerifiedAt: user.emailVerifiedAt,
            legacyCreatedAt: user.createdAt,
            legacyUpdatedAt: user.updatedAt,
            legacyUserInfo: user.userInfo
          })
        });
        progress.shadowWriteCount += 1;
      }

      if (scopes.includes("role")) {
        progress.shadowWriteCount += await this.repository.replaceRoleAssignmentsShadow(
          user.id,
          user.roles.map((roleName) => ({
            identityUserId,
            legacyUserId: user.id,
            roleName,
            source: "legacy-shadow"
          }))
        );
      }

      if (scopes.includes("organization")) {
        progress.shadowWriteCount += await this.repository.replaceOrganizationMembershipsShadow(
          user.id,
          user.organizations.map((organization) => ({
            identityUserId,
            legacyUserId: user.id,
            organizationId: organization.id,
            organizationRole: "member",
            source: "legacy-shadow",
            metadata: sanitizeMetadata({
              legacyName: organization.name,
              legacyTitle: organization.title,
              legacyCreatedAt: organization.createdAt,
              legacyUpdatedAt: organization.updatedAt
            })
          }))
        );
      }

      if (scopes.includes("plugin")) {
        await this.repository.upsertPluginSubjectMap({
          identityUserId,
          legacyUserId: user.id,
          metadata: sanitizeMetadata({
            source: "iam-reconciliation",
            pluginIdentity: "legacy-compatible"
          })
        });
        progress.shadowWriteCount += 1;
      }
    }
  }

  private async collectReconciliationItems(
    runKey: string,
    users: LegacyUserReadModel[],
    scopes: IamReconciliationScope[]
  ): Promise<IamReconciliationItemInput[]> {
    const items: IamReconciliationItemInput[] = [];
    const permissionsByUser = scopes.includes("permission") && users.length
      ? await this.legacyReader.withRbacSnapshot(view => view.subjects(users.map(user => user.id)))
      : null;
    for (const user of users) {
      const identity = await this.repository.getIdentityUserByLegacyId(user.id);
      const identityUserId = identity?.id ?? identityUserIdForLegacy(user.id);

      if (scopes.includes("user")) {
        items.push(...this.compareUser(runKey, user, identity));
      }
      if (scopes.includes("role")) {
        const shadowRoles = await this.repository.listRoleAssignmentsShadow(user.id);
        items.push(
          ...this.compareSet(runKey, "role", user, identityUserId, {
            fieldPath: "roles",
            legacyValues: user.roles,
            identityValues: shadowRoles.map((role) => role.roleName),
            severity: "p1",
            message: "Legacy roles and identity shadow roles differ."
          })
        );
      }
      if (permissionsByUser) {
        const permissions = permissionsByUser.permissionsFor(user.id);
        items.push(
          this.item(runKey, "permission", "info", user, identityUserId, "permissions", permissions.map((permission) => permission.name), null, {
            message: "Permissions are still derived from legacy Yii RBAC in phase 7 reconciliation readonly mode.",
            metadata: {
              source: "legacy-yii-rbac",
              permissionCount: permissions.length,
              identityPermissionShadow: "not_materialized"
            }
          })
        );
      }
      if (scopes.includes("organization")) {
        const shadowOrganizations = await this.repository.listOrganizationMembershipsShadow(user.id);
        items.push(
          ...this.compareSet(runKey, "organization", user, identityUserId, {
            fieldPath: "organizations",
            legacyValues: user.organizations.map((organization) => String(organization.id)),
            identityValues: shadowOrganizations.map((organization) => String(organization.organizationId)),
            severity: "p1",
            message: "Legacy organizations and identity shadow organizations differ."
          })
        );
      }
      if (scopes.includes("plugin")) {
        const subjectMaps = await this.repository.listSubjectMaps(identity?.id ?? identityUserId);
        const expectedSubject = `legacy:${user.id}`;
        const hasPluginSubject = subjectMaps.some(
          (subject) => subject.subjectType === "plugin_user" && subject.subjectId === expectedSubject && subject.status === "active"
        );
        if (!hasPluginSubject) {
          items.push(
            this.item(runKey, "plugin", "p2", user, identityUserId, "plugin.subjectMap", expectedSubject, null, {
              message: "Plugin identity subject map is missing from identity shadow data.",
              metadata: { expectedSubjectType: "plugin_user" }
            })
          );
        }
      }
    }

    return items;
  }

  private compareUser(
    runKey: string,
    legacyUser: LegacyUserReadModel,
    identity: Awaited<ReturnType<IamRepository["getIdentityUserByLegacyId"]>>
  ): IamReconciliationItemInput[] {
    const identityUserId = identity?.id ?? identityUserIdForLegacy(legacyUser.id);
    if (!identity) {
      return [
        this.item(runKey, "user", "p1", legacyUser, identityUserId, "identityUser", legacyUser.id, null, {
          message: "Identity shadow user is missing for legacy user.",
          metadata: { expectedIdentityUserId: identityUserId }
        })
      ];
    }

    const items: IamReconciliationItemInput[] = [];
    if (identity.legacyUserId !== legacyUser.id) {
      items.push(
        this.item(runKey, "user", "p0", legacyUser, identity.id, "legacyUserId", legacyUser.id, identity.legacyUserId, {
          message: "Identity user maps to a different legacy user id."
        })
      );
    }
    if ((identity.username ?? null) !== (legacyUser.username ?? null)) {
      items.push(
        this.item(runKey, "user", "p2", legacyUser, identity.id, "username", legacyUser.username, identity.username, {
          message: "Legacy username and identity shadow username differ."
        })
      );
    }
    if ((identity.email ?? null) !== (legacyUser.email ?? null)) {
      items.push(
        this.item(runKey, "user", "p2", legacyUser, identity.id, "email", legacyUser.email, identity.email, {
          message: "Legacy email and identity shadow email differ."
        })
      );
    }
    const legacyStatus = normalizeLegacyStatus(legacyUser.status);
    if (identity.status !== legacyStatus) {
      items.push(
        this.item(runKey, "user", "p1", legacyUser, identity.id, "status", legacyStatus, identity.status, {
          message: "Legacy account status and identity shadow status differ."
        })
      );
    }

    return items;
  }

  private compareSet(
    runKey: string,
    scope: IamReconciliationScope,
    user: LegacyUserReadModel,
    identityUserId: string,
    input: {
      fieldPath: string;
      legacyValues: string[];
      identityValues: string[];
      severity: "p1" | "p2";
      message: string;
    }
  ): IamReconciliationItemInput[] {
    const legacy = normalizeSet(input.legacyValues);
    const identity = normalizeSet(input.identityValues);
    if (JSON.stringify(legacy) === JSON.stringify(identity)) {
      return [];
    }

    return [
      this.item(runKey, scope, input.severity, user, identityUserId, input.fieldPath, legacy, identity, {
        message: input.message,
        metadata: {
          legacyCount: legacy.length,
          identityCount: identity.length
        }
      })
    ];
  }

  private item(
    runKey: string,
    scope: IamReconciliationScope,
    severity: "p0" | "p1" | "p2" | "info",
    user: LegacyUserReadModel,
    identityUserId: string | null,
    fieldPath: string,
    legacyValue: unknown,
    identityValue: unknown,
    input: { message: string; metadata?: Record<string, unknown> }
  ): IamReconciliationItemInput {
    return {
      runKey,
      scope,
      severity,
      legacySubjectType: "legacy_user",
      legacySubjectId: String(user.id),
      identitySubjectType: identityUserId ? "identity_user" : null,
      identitySubjectId: identityUserId,
      fieldPath,
      legacyValueHash: hashValue(legacyValue),
      identityValueHash: hashValue(identityValue),
      message: input.message,
      metadata: sanitizeMetadata({
        legacyUserId: user.id,
        ...input.metadata
      })
    };
  }

  private assertConfiguredForReport(): void {
    if (!this.repository.isConfigured()) {
      throw new ServiceUnavailableException({
        code: "IDENTITY_DB_NOT_CONFIGURED",
        message: "Identity database is not configured for IAM reconciliation."
      });
    }
  }

  private runMetadata(input: Record<string, unknown>): Record<string, unknown> {
    return sanitizeMetadata({
      phase: "7",
      migrationStage: "identity-iam-data-reconciliation",
      nonUserFacing: true,
      ...input
    });
  }

  private reconciliationBatchMetadata(input: IamReconciliationInput, users: LegacyUserReadModel[], limit: number): Record<string, unknown> {
    const ids = users.map((user) => user.id);
    const maxLegacyUserId = ids.length > 0 ? Math.max(...ids) : null;
    const cursorBatch = !input.legacyUserIds?.length;

    return {
      explicitLegacyUserIds: input.legacyUserIds ?? null,
      afterLegacyUserId: input.afterLegacyUserId ?? 0,
      requestedLimit: limit,
      sampledLegacyUserIds: ids,
      maxLegacyUserId,
      nextAfterLegacyUserId: cursorBatch && users.length === limit ? maxLegacyUserId : null
    };
  }

  private reconciliationRunStatus(
    run: IamReconciliationRunRow,
    severitySummary?: ReturnType<typeof summarizeItems> | null,
    includeCounts = false
  ) {
    return {
      runKey: run.runKey,
      scope: run.scope,
      mode: run.mode,
      status: run.status,
      startedAt: run.startedAt,
      finishedAt: run.finishedAt,
      sampleCount: run.sampleCount,
      mismatchCount: run.mismatchCount,
      p0Count: run.p0Count,
      p1Count: run.p1Count,
      p2Count: includeCounts ? severitySummary?.p2 : undefined,
      infoCount: includeCounts ? severitySummary?.info : undefined,
      safetyGatePassed: reconciliationPassed(run, severitySummary),
      metadata: run.metadata
    };
  }

  private verifyToken(token: string | null | undefined): VerifiedAccessToken {
    if (!token) {
      throw new UnauthorizedException({
        code: "AUTHORIZATION_REQUIRED",
        message: "Bearer token is required for plugin IAM view."
      });
    }

    try {
      return this.jwtIssuer.verifyAccessToken(token);
    } catch {
      throw new UnauthorizedException({
        code: "TOKEN_INVALID",
        message: "Identity token is invalid."
      });
    }
  }
}

function safeIamAuthzReadErrorCode(error: unknown): string {
  if (error && typeof error === "object") {
    const response = "getResponse" in error && typeof error.getResponse === "function" ? error.getResponse() : null;
    if (response && typeof response === "object" && "code" in response && typeof response.code === "string") {
      const code = response.code.slice(0, 160);
      return /^[A-Z0-9_]+$/.test(code) ? code : "IDENTITY_AUTHZ_READ_FAILED";
    }
  }

  return "IDENTITY_AUTHZ_READ_FAILED";
}

function normalizeLegacyStatus(status: number): "active" | "inactive" {
  return status === 10 ? "active" : "inactive";
}

function derivedLegacySubject(identityUserId: string, legacyUserId: number) {
  return [
    {
      identityUserId,
      subjectType: "legacy_user",
      subjectId: String(legacyUserId),
      source: "legacy-derived",
      status: "active",
      metadata: null,
      createdAt: null,
      updatedAt: null
    }
  ];
}

function pluginUserShape(user: LegacyUserReadModel, claims: VerifiedAccessToken, allowTokenRoles: boolean) {
  return {
    id: user.id,
    uid: user.id,
    identityUserId: `legacy:${user.id}`,
    username: user.username ?? claims.username,
    email: user.email,
    nickname: user.nickname,
    roles: allowTokenRoles && !user.roles.length ? claims.roles : user.roles,
    organizations: user.organizations,
    sessionId: claims.sessionId
  };
}

function identityUserIdForLegacy(legacyUserId: number): string {
  return `legacy:${legacyUserId}`;
}

function normalizeSet(values: string[]): string[] {
  return [...new Set(values.map((value) => value.trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
}

function stableJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map(stableJson).join(",")}]`;
  }
  if (value && typeof value === "object") {
    return `{${Object.entries(value as Record<string, unknown>)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, entry]) => `${JSON.stringify(key)}:${stableJson(entry)}`)
      .join(",")}}`;
  }

  return JSON.stringify(value);
}

function hashValue(value: unknown): string | null {
  if (value === null || value === undefined) {
    return null;
  }

  return createHash("sha256").update(stableJson(value)).digest("hex");
}

function summarizeItems(items: Array<{ severity: string }>) {
  return {
    p0: items.filter((item) => item.severity === "p0").length,
    p1: items.filter((item) => item.severity === "p1").length,
    p2: items.filter((item) => item.severity === "p2").length,
    info: items.filter((item) => item.severity === "info").length
  };
}

function nextRecommendedAction(blockers: string[], canApplyShadow: boolean): string {
  if (blockers.includes("identity_schema_not_ready")) {
    return "run_schema_ensure_then_readiness";
  }
  if (blockers.includes("iam_disabled") || blockers.includes("identity_primary_forbidden_in_phase_7")) {
    return "restore_phase_7_readonly_iam_flags";
  }
  if (blockers.includes("iam_write_modes_must_stay_disabled") || blockers.includes("usage_billing_must_stay_dry_run")) {
    return "restore_safety_flags_before_reconciliation";
  }
  if (blockers.includes("no_succeeded_reconciliation_baseline")) {
    return canApplyShadow ? "run_small_shadow_apply_then_dry_run_baseline" : "run_small_dry_run_baseline";
  }
  if (blockers.includes("p0_mismatches_block_cutover") || blockers.includes("p1_mismatches_block_cutover")) {
    return "fix_or_exempt_p0_p1_before_expanding";
  }
  if (blockers.length > 0) {
    return "resolve_blockers_before_expanding";
  }

  return "expand_next_reconciliation_batch_with_cursor";
}

function redactItemsForResponse(items: Array<IamReconciliationItemInput & { createdAt?: string | null }>) {
  return items.map((item) => ({
    runKey: item.runKey,
    scope: item.scope,
    severity: item.severity,
    legacySubjectType: item.legacySubjectType,
    legacySubjectId: item.legacySubjectId,
    identitySubjectType: item.identitySubjectType,
    identitySubjectId: item.identitySubjectId,
    fieldPath: item.fieldPath,
    legacyValueHash: item.legacyValueHash,
    identityValueHash: item.identityValueHash,
    message: item.message,
    metadata: item.metadata,
    createdAt: item.createdAt ?? null
  }));
}
