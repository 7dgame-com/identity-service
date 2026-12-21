import { ServiceUnavailableException } from "@nestjs/common";
import type { AccountLifecycleOperationRepository } from "./account-lifecycle-operation.repository.js";
import type { IdentitySessionRepository } from "./identity-session.repository.js";
import type { LegacySessionRevocationService } from "./legacy-session-revocation.service.js";

// The MySQL change has already committed. A retry can only finish revocation,
// never replay the credential or membership mutation.
export async function finishRevocation(
  operations: AccountLifecycleOperationRepository,
  sessions: IdentitySessionRepository,
  legacy: LegacySessionRevocationService,
  key: string,
  ids: number[],
  reason: "password.change" | "password.reset" = "password.change"
) {
  const remaining = [...new Set(ids)];
  for (const id of [...remaining]) {
    // Attempt both stores even if one is temporarily unavailable.
    const [current, previous] = await Promise.allSettled([
      sessions.revokeUserSessions(id),
      legacy.revokeUserSessions(id, reason)
    ]);
    if (current.status !== "fulfilled" || previous.status !== "fulfilled" ||
        !previous.value.attempted || !previous.value.ok || !Number.isSafeInteger(previous.value.revoked)) continue;
    remaining.splice(remaining.indexOf(id), 1);
  }
  if (remaining.length) {
    await operations.finishShared(key, "revoke_pending", remaining);
    throw new ServiceUnavailableException({
      code: "SESSION_REVOCATION_PENDING", message: "变更已提交，会话撤销待确认，请勿重新提交变更"
    });
  }
  await operations.finishShared(key, "completed");
}
