import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import type { ConnectionOptions } from "mysql2/promise";

type Database = "IDENTITY_DB" | "LEGACY_DB" | "LEGACY_WRITE_DB";

// A cold caching_sha2_password handshake must use a key from a trusted file.
// Leave mysql2's secure defaults intact when no key is configured.
export function mysqlServerKey(database: Database, env = process.env): Pick<ConnectionOptions, "serverPublicKey"> {
  const path = env[`${database}_SERVER_PUBLIC_KEY`]?.trim() ||
    (database === "LEGACY_WRITE_DB" && env.LEGACY_DB_SERVER_PUBLIC_KEY?.trim());
  if (!path) return {};
  const pem = readFileSync(path, "utf8").trim();
  if (!/^-----BEGIN (?:RSA )?PUBLIC KEY-----/.test(pem) || createPublicKey(pem).asymmetricKeyType !== "rsa") {
    throw new Error(`Expected a MySQL RSA public key for ${database}`);
  }
  return { serverPublicKey: pem };
}
