import { describe, expect, it } from "vitest";
import {
  ProfileWriteOperationRepository,
  profileWriteReplayResponseFromOperation,
  profileWriteResponseReplayMetadata,
  redactProfileWriteMetadata
} from "../src/profile-write-operation.repository.js";
import {
  PluginUserWriteOperationRepository,
  pluginUserWriteReplayResponseFromOperation,
  pluginUserWriteResponseReplayMetadata,
  redactPluginUserWriteMetadata
} from "../src/plugin-user-write-operation.repository.js";

const ledgers = [
  {
    name: "profile", repository: ProfileWriteOperationRepository, prepare: profileWriteResponseReplayMetadata,
    replay: profileWriteReplayResponseFromOperation, request: redactProfileWriteMetadata
  },
  {
    name: "user management", repository: PluginUserWriteOperationRepository, prepare: pluginUserWriteResponseReplayMetadata,
    replay: pluginUserWriteReplayResponseFromOperation, request: redactPluginUserWriteMetadata
  }
];

describe.each(ledgers)("$name response replay", ({ repository, prepare, replay, request }) => {
  async function persist(metadata: Record<string, unknown>) {
    let saved = "";
    const pool = { execute: async (_sql: string, params: unknown[]) => { saved = String(params.at(-2)); } };
    const ledger = Object.assign(Object.create(repository.prototype), { pool, ensureSchema: async () => {} });
    await ledger.update({ operationKey: "check", status: "completed", metadata });
    return JSON.parse(saved);
  }

  it.each([0, 200, "OK", "0", "x".repeat(80)])("keeps only the top-level business code %s", async code => {
    const input = { status: 200, body: { code, data: { code: "private", token: "private", items: [{ code: "private" }] } } };
    const receipt = prepare(input);
    expect(JSON.stringify(receipt)).not.toContain("private");
    const metadata = await persist({ ...receipt, code: "private", detail: { code: "private" } });
    expect(JSON.stringify(metadata)).not.toContain("private");
    expect(replay({ status: "completed", metadata })).toEqual({
      status: 200, body: { code, data: { code: "[redacted]", token: "[redacted]", items: [{ code: "[redacted]" }] } }
    });
    expect(input.body.data.code).toBe("private");
  });

  it("does not treat an arbitrary request as a trusted operation envelope", async () => {
    const raw = { responseReplay: { httpStatus: 200, body: { code: 0, data: { code: "private" } } } };
    expect(request(raw)).toMatchObject({ responseReplay: { body: { code: "[redacted]" } } });
    const metadata = await persist(raw);
    expect(metadata).toMatchObject({ responseReplay: { body: { code: 0, data: { code: "[redacted]" } } } });
    expect(replay({ status: "failed", metadata })).toBeNull();
    expect(replay({ status: "legacy_completed", metadata })).toBeNull();
  });

  it("masks structured or oversized codes before they leave the response sanitizer", async () => {
    for (const code of [["private"], { token: "private" }, true, "x".repeat(81)]) {
      const receipt = prepare({ status: 201, body: { code } });
      expect(receipt).toMatchObject({ responseReplay: { body: { code: "[redacted]" } } });
      expect(await persist(receipt)).toEqual(receipt);
    }
  });

  it("counts the depth of the body independently of the ledger wrapper", async () => {
    const nest = (depth: number, value: unknown): unknown => depth ? { item: nest(depth - 1, value) } : value;
    for (const depth of [6, 7, 8, 9]) {
      const receipt = prepare({ status: 200, body: nest(depth, "value") });
      const metadata = await persist(receipt);
      expect(metadata).toEqual(receipt);
      expect(replay({ status: "completed", metadata })?.body).toEqual(nest(depth, depth > 8 ? "[truncated]" : "value"));
    }
  });
});
