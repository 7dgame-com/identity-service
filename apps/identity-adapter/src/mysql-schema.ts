import type { Pool, RowDataPacket } from "mysql2/promise";

// Only for static column definitions supplied by the owning repository.
// Shared deployments provision their tables separately.
export async function ensureMysqlColumn(
  pool: Pool, table: string, column: string, definition: string
): Promise<void> {
  const exists = async () => {
    const [rows] = await pool.query<RowDataPacket[]>(
      `SELECT 1 FROM information_schema.columns
        WHERE table_schema = DATABASE() AND table_name = ? AND column_name = ?
        LIMIT 1`,
      [table, column]
    );
    return rows.length > 0;
  };

  if (await exists()) return;
  try {
    await pool.query(`ALTER TABLE ?? ADD COLUMN ?? ${definition}`, [table, column]);
  } catch (error) {
    // Another process can add this column between our check and ALTER.
    if ((error as { code?: string })?.code !== "ER_DUP_FIELDNAME" || !(await exists())) throw error;
  }
}
