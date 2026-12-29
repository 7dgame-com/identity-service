// Share one attempt per repository instance. Only idempotent schema setup
// belongs here. A failed request sees the original error and never retries
// its business operation. A later request may start a fresh attempt.
export function schemaInitializer(create: () => Promise<void>): () => Promise<void> {
  let ready: Promise<void> | undefined;
  return () => {
    ready ??= create().catch(error => {
      ready = undefined;
      throw error;
    });
    return ready;
  };
}
