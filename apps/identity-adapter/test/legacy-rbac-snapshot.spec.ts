import { describe, expect, it, vi } from "vitest";
import { IamService } from "../src/iam.service.js";
import { LegacyIdentityReader } from "../src/legacy-identity.reader.js";

function fixture(size: number, failAt = 0) {
  const rows = Array.from({ length: size }, (_, i) => ({ id: i + 1 }));
  const calls: string[] = [];
  const batches: number[][] = [];
  const conn = {
    release: vi.fn(), rollback: vi.fn(), commit: vi.fn(),
    async query(sql: string, values: unknown[]) {
      const query = sql.replace(/\s+/g, " ").trim();
      calls.push(query);
      if (!query.startsWith("SELECT")) return [[]];
      if (query.includes("FROM auth_item_child")) return [[
        { parent: "teacher", child: "see" }, { parent: "teacher", child: "edit" }
      ]];
      if (query.includes("FROM auth_item ")) return [[
        { name: "teacher", type: 1 }, { name: "see", type: 2 }, { name: "edit", type: 2, description: "Change" }
      ]];
      if (query.includes("auth_assignment")) {
        if (query.includes("WHERE user_id = ?")) {
          return [values[0] === "1" ? [{ itemName: "teacher" }] : []];
        }
        expect(query).toContain("aa.user_id = CAST(u.id AS CHAR CHARACTER SET ascii)");
        const ids = values[0] as number[];
        batches.push(ids);
        if (batches.length === failAt) throw new Error("assignment read failed");
        return [ids.flatMap<{ userId: string; name: string; type: number | null }>(id => id === 1
          ? [{ userId: "1", name: "teacher", type: 1 }, { userId: "1", name: "edit", type: 2 }]
          : id === 5 ? [{ userId: "5", name: "teacher", type: null }] : [])];
      }
      expect(query).toMatch(/^SELECT id FROM user /);
      return [rows];
    }
  };
  const pool = { getConnection: vi.fn(async () => conn) };
  const legacyReader = Object.assign(Object.create(LegacyIdentityReader.prototype), { pool }) as LegacyIdentityReader;
  const repository = { isConfigured: () => true, upsertPermissionPolicyCandidate: vi.fn(), replaceSubjectAssignments: vi.fn() };
  const service = Object.assign(Object.create(IamService.prototype), {
    legacyReader, repository, config: { iam: { reconciliationBatchSize: 5000, permissionModelImportEnabled: true } }
  }) as IamService;
  return { service, legacyReader, repository, conn, calls, batches };
}

describe("legacy RBAC import and audit snapshots", () => {
  it("reads one user's assignments and rules in the same snapshot and skips the graph when unassigned", async () => {
    const { legacyReader, calls, conn } = fixture(2);
    expect((await legacyReader.listUserPermissions(1)).map(p => p.name)).toEqual(["edit", "see"]);
    expect(await legacyReader.listUserPermissions(2)).toEqual([]);
    expect(calls.filter(sql => sql.includes("CONSISTENT SNAPSHOT, READ ONLY"))).toHaveLength(2);
    expect(calls.filter(sql => sql.includes("FROM auth_item_child"))).toHaveLength(1);
    expect(conn.commit).toHaveBeenCalledTimes(2);
  });

  it("uses one graph and bounded assignment batches, keeping the two permission views independent", async () => {
    const { service, calls, conn, batches } = fixture(201);
    const result = await service.importPermissionModel({});
    expect(result.summary).toEqual({ sampledUsers: 201, mismatchCount: 1, unknownAssignmentCount: 0, subjectAssignmentWriteCount: 0 });
    expect(batches.map(ids => ids.length)).toEqual([100, 100, 1]);
    expect(calls[1]).toContain("CONSISTENT SNAPSHOT, READ ONLY");
    expect(calls.filter(s => s.includes("FROM auth_item_child"))).toHaveLength(1);
    expect(calls.filter(s => s.includes("FROM auth_item "))).toHaveLength(1);
    expect(conn.commit).toHaveBeenCalledOnce();
    expect(conn.release).toHaveBeenCalledOnce();
  });

  it("returns direct provenance in preference to inherited permissions without leaking state across users", async () => {
    const { legacyReader, batches } = fixture(3);
    const result = await legacyReader.withRbacSnapshot(view => view.subjects([1, 2, 1]));
    expect(batches).toEqual([[1, 2]]);
    expect(result.permissionsFor(1)).toEqual([
      { name: "edit", description: "Change", source: "direct" },
      { name: "see", description: null, source: "role-child" }
    ]);
    expect(result.permissionsFor(2)).toEqual([]);
  });

  it("does not read a policy for an entirely unassigned audit page", async () => {
    const { legacyReader, calls } = fixture(3);
    const result = await legacyReader.withRbacSnapshot(view => view.subjects([2, 3]));
    expect(result.permissionsFor(3)).toEqual([]);
    expect(calls.filter(sql => sql.startsWith("SELECT"))).toHaveLength(1);
  });

  it("rejects an invalid checksum before reading user assignments", async () => {
    const { service, batches, conn, repository } = fixture(100);
    await expect(service.importPermissionModel({ apply: true, expectedChecksum: "0".repeat(64) }))
      .rejects.toMatchObject({ response: { code: "IAM_PERMISSION_MODEL_CHECKSUM_MISMATCH" } });
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(batches).toEqual([]);
    expect(repository.upsertPermissionPolicyCandidate).not.toHaveBeenCalled();
  });

  it("discards partial input if an assignment batch fails and does not reuse a previous request's policy", async () => {
    const { service, calls, conn, repository } = fixture(101, 4);
    const { candidate } = await service.importPermissionModel({});
    await expect(service.importPermissionModel({ apply: true, expectedChecksum: candidate.checksum }))
      .rejects.toThrow("assignment read failed");
    expect(calls.filter(s => s.includes("FROM auth_item_child"))).toHaveLength(2);
    expect(conn.rollback).toHaveBeenCalledOnce();
    expect(conn.release).toHaveBeenCalledTimes(2);
    expect(repository.upsertPermissionPolicyCandidate).not.toHaveBeenCalled();
    expect(repository.replaceSubjectAssignments).not.toHaveBeenCalled();
  });
});
