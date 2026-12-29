import { BadRequestException } from "@nestjs/common";
import { z } from "zod";

// Numeric strings are accepted by existing internal callers. Do not coerce
// booleans, null or nested arrays to user ids, limits or cursor positions.
const integer = z.union([z.number(), z.string().trim().regex(/^\d+$/).transform(Number)]).pipe(z.int());
const positive = integer.refine(n => n > 0);

// A missing selector intentionally selects a page. Invalid or misspelled
// selectors must never turn a targeted backfill into an unrestricted page.
const selection = z.strictObject({
  legacyUserIds: z.array(positive).min(1).optional(),
  afterLegacyUserId: integer.refine(n => n >= 0).optional(),
  limit: positive.optional(),
  applyShadow: z.unknown().optional(),
  confirmApplyShadow: z.unknown().optional(),
  dryRun: z.boolean().optional()
});

export function parseProfileReconciliationInput(raw: unknown) {
  const parsed = selection.safeParse(raw ?? {});
  if (!parsed.success) {
    throw new BadRequestException({
      code: "INVALID_PROFILE_RECONCILIATION_PAYLOAD",
      message: "Profile reconciliation requires valid user IDs, cursor and batch size."
    });
  }
  const input = parsed.data;
  return {
    // Cap before de-duplication so duplicates never pull another target into the batch.
    legacyUserIds: input.legacyUserIds ? [...new Set(input.legacyUserIds.slice(0, 100))] : undefined,
    afterLegacyUserId: input.afterLegacyUserId ?? 0,
    limit: Math.min(500, input.limit ?? 50),
    applyShadow: input.dryRun !== true && input.applyShadow === true && input.confirmApplyShadow === true
  };
}

export type ProfileReconciliationInput = ReturnType<typeof parseProfileReconciliationInput>;
