import type { INestApplication } from "@nestjs/common";

// Supertest sends requests to 127.0.0.1. Reserve that address for the
// lifetime of this fixture instead of opening a wildcard port per request.
export async function listenTestApp(app: INestApplication): Promise<void> {
  await app.listen(0, "127.0.0.1");
}
