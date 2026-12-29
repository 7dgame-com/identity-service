export interface MysqlTestTarget { host: string; port: number; database: string; user: string; password: string; }

export function safeMysqlTestTarget(): MysqlTestTarget {
  if (process.env.IDENTITY_TEST_MYSQL !== "1" || process.env.NODE_ENV === "production") {
    throw new Error("MySQL integration requires the explicit test switch outside production.");
  }
  const target = {
    host: process.env.IDENTITY_DB_HOST?.trim().toLowerCase() ?? "",
    port: Number(process.env.IDENTITY_DB_PORT ?? 3306),
    database: process.env.IDENTITY_DB_NAME?.trim() ?? "",
    user: process.env.IDENTITY_DB_USER?.trim() ?? "",
    password: process.env.IDENTITY_DB_PASSWORD ?? ""
  };
  if (!["127.0.0.1", "localhost", "::1"].includes(target.host) || !target.database.toLowerCase().endsWith("_test")) {
    throw new Error("MySQL integration is restricted to a local disposable *_test database.");
  }
  if (!target.user || !target.password || !Number.isInteger(target.port) || target.port < 1 || target.port > 65_535) {
    throw new Error("MySQL integration test configuration is incomplete.");
  }
  return target;
}
