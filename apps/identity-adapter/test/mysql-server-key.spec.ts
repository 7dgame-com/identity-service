import { generateKeyPairSync } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { mysqlServerKey } from "../src/mysql-server-key.js";

it("preserves mysql2 defaults and keeps Identity and legacy pins separate", () => {
  for (const database of ["IDENTITY_DB", "LEGACY_DB", "LEGACY_WRITE_DB"] as const) {
    expect(mysqlServerKey(database, {})).toEqual({});
  }
  const dir = mkdtempSync(join(tmpdir(), "mysql-test-key-"));
  try {
    const file = join(dir, "server.pem");
    const pem = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ format: "pem", type: "spki" });
    writeFileSync(file, pem);
    const legacy = { LEGACY_DB_SERVER_PUBLIC_KEY: file };
    expect(mysqlServerKey("IDENTITY_DB", legacy)).toEqual({});
    expect(mysqlServerKey("LEGACY_DB", legacy)).toEqual({ serverPublicKey: pem.toString().trim() });
    expect(mysqlServerKey("LEGACY_WRITE_DB", legacy)).toEqual(mysqlServerKey("LEGACY_DB", legacy));
    expect(() => mysqlServerKey("LEGACY_WRITE_DB", { ...legacy, LEGACY_WRITE_DB_SERVER_PUBLIC_KEY: file + ".missing" })).toThrow();
    writeFileSync(file, "");
    expect(() => mysqlServerKey("IDENTITY_DB", { IDENTITY_DB_SERVER_PUBLIC_KEY: file })).toThrow();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
