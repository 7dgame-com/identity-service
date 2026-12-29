import { once } from "node:events";
import { createServer, type AddressInfo } from "node:net";
import { afterEach, expect, it, vi } from "vitest";
import { InvitationRedisReader, RedisClient } from "../src/invitation-redis.reader.js";

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); });

// Serve just the two RESP reads on loopback. The scan pages are scripted to
// exercise duplicates and empty pages that a stable test database may not emit.
async function fixture(test: (reader: InvitationRedisReader, requests: string[]) => Promise<void>) {
  const requests: string[] = [];
  const server = createServer(socket => {
    let pending = "";
    socket.on("data", chunk => {
      pending += chunk.toString();
      while (pending.length > 0) {
        const match = /^\*2\r\n\$\d+\r\n(HGETALL|TTL)\r\n\$\d+\r\ninvite:(\w+)\r\n/.exec(pending);
        if (!match) break;
        pending = pending.slice(match[0].length);
        const [, op, code] = match;
        requests.push(op + ":" + code);
        if (op === "TTL") socket.write(code === "gone" ? ":-2\r\n" : ":60\r\n");
        else if (code === "gone") socket.write("*0\r\n");
        else if (code === "wrong") socket.write("-WRONGTYPE expected a hash\r\n");
        else socket.write("*2\r\n$5\r\nquota\r\n$1\r\n" + code + "\r\n");
      }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    vi.stubEnv("IDENTITY_INVITATION_REDIS_URL", "redis://127.0.0.1:" + (server.address() as AddressInfo).port);
    vi.stubEnv("IDENTITY_INVITATION_REDIS_MAX_KEYS", "3");
    await test(new InvitationRedisReader(), requests);
  } finally {
    await new Promise<void>(resolve => server.close(() => resolve()));
  }
}

it.each([true, false])("limits unique scanned keys and reports actual truncation (%s)", async more => {
  vi.spyOn(RedisClient.prototype, "scan")
    .mockResolvedValueOnce({ cursor: "2", keys: ["invite:1", "invite:1"] })
    .mockResolvedValueOnce({ cursor: "3", keys: [] })
    .mockResolvedValueOnce({ cursor: "0", keys: ["invite:gone", "invite:2", "invite:1", ...(more ? ["invite:3"] : [])] });
  await fixture(async (reader, requests) => {
    const result = await reader.scanInvitations();
    expect(result).toMatchObject({ configured: true, scannedKeys: 3, truncated: more });
    expect(result.invitations.map(row => [row.code, row.quota, row.ttl])).toEqual([["1", 1, 60], ["2", 2, 60]]);
    expect(requests.filter(command => command.startsWith("HGETALL"))).toEqual(["HGETALL:1", "HGETALL:gone", "HGETALL:2"]);
  });
});

it("propagates a Redis failure in the middle of a page", async () => {
  vi.spyOn(RedisClient.prototype, "scan").mockResolvedValue({ cursor: "0", keys: ["invite:1", "invite:wrong", "invite:2"] });
  await fixture(async reader => {
    await expect(reader.scanInvitations()).rejects.toThrow("WRONGTYPE");
  });
});

it("keeps the diagnostic cap separate from the complete management list", async () => {
  vi.spyOn(RedisClient.prototype, "scan").mockResolvedValue({
    cursor: "0", keys: ["invite:1", "invite:2", "invite:3", "invite:4"]
  });
  await fixture(async reader => {
    const diagnostic = await reader.scanInvitations();
    expect(diagnostic).toMatchObject({ scannedKeys: 3, truncated: true });
    const list = await reader.scanInvitations(null, "management");
    expect(list).toMatchObject({ scannedKeys: 4, truncated: false });
    expect(list.invitations.map(row => row.code)).toEqual(["1", "2", "3", "4"]);
  });
});
