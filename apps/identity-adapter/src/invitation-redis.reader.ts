import { Socket } from "node:net";
import { Injectable } from "@nestjs/common";
import { loadConfig } from "./config.js";

export interface LegacyRedisInvitation {
  code: string;
  key: string;
  quota: number | null;
  remaining: number | null;
  expiresAt: number | null;
  creatorId: number | null;
  creatorName: string | null;
  note: string | null;
  createdAt: number | null;
  ttl: number | null;
  raw: Record<string, string>;
}

export interface LegacyRedisInvitationScan {
  configured: boolean;
  scannedKeys: number;
  truncated: boolean;
  invitations: LegacyRedisInvitation[];
}

@Injectable()
export class InvitationRedisReader {
  private readonly config = loadConfig();

  isConfigured(): boolean {
    return Boolean(this.config.invitationDiagnostics.redisUrl);
  }

  async scanInvitations(
    code?: string | null, purpose: "inspection" | "management" = "inspection"
  ): Promise<LegacyRedisInvitationScan> {
    if (!this.config.invitationDiagnostics.redisUrl) {
      return {
        configured: false,
        scannedKeys: 0,
        truncated: false,
        invitations: []
      };
    }

    const client = new RedisClient(this.config.invitationDiagnostics.redisUrl);
    try {
      await client.connect();
      if (code) {
        const key = `invite:${code}`;
        const raw = await client.hgetall(key);
        if (Object.keys(raw).length === 0) {
          return {
            configured: true,
            scannedKeys: 1,
            truncated: false,
            invitations: []
          };
        }

        return {
          configured: true,
          scannedKeys: 1,
          truncated: false,
          invitations: [normalizeInvitation(key, raw, await client.ttl(key))]
        };
      }

      // Diagnostics and imports expose truncation. The management endpoint
      // returns a plain array and must not silently omit active codes.
      const limit = purpose === "management" ? Infinity : this.config.invitationDiagnostics.maxKeys;
      return await this.scanAll(client, limit);
    } finally {
      client.close();
    }
  }

  private async scanAll(client: RedisClient, maxKeys: number): Promise<LegacyRedisInvitationScan> {
    let cursor = "0";
    const keys = new Set<string>();
    let truncated = false;
    const scanCount = this.config.invitationDiagnostics.scanCount;

    do {
      const result = await client.scan(cursor, "invite:*", scanCount);
      cursor = result.cursor;
      for (const key of result.keys) {
        // SCAN can repeat a key, even after an empty page. A duplicate
        // neither consumes the scan budget nor proves there is more data.
        if (keys.has(key)) continue;
        if (keys.size >= maxKeys) {
          truncated = true;
          cursor = "0";
          break;
        }
        keys.add(key);
      }
    } while (cursor !== "0");

    const invitations: LegacyRedisInvitation[] = [];
    for await (const { key, raw, ttl } of client.hashesWithTtl([...keys])) {
      if (Object.keys(raw).length > 0) invitations.push(normalizeInvitation(key, raw, ttl));
    }
    return {
      configured: true,
      scannedKeys: keys.size,
      truncated,
      invitations
    };
  }
}

export class RedisClient {
  private socket: Socket | null = null;
  private buffer = Buffer.alloc(0);

  constructor(private readonly redisUrl: string) {}

  async connect(): Promise<void> {
    const url = new URL(this.redisUrl);
    const socket = new Socket();
    this.socket = socket;
    socket.setTimeout(3000, () => socket.destroy(new Error("Redis operation timed out")));
    // An idle connection may close between command responses.
    socket.on("error", () => socket.destroy());
    socket.on("data", (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
    });

    await new Promise<void>((resolve, reject) => {
      socket.once("error", reject);
      socket.connect(Number(url.port || 6379), url.hostname, () => {
        socket.off("error", reject);
        resolve();
      });
    });

    if (url.password) {
      const username = url.username ? [decodeURIComponent(url.username)] : [];
      await this.command("AUTH", ...username, decodeURIComponent(url.password));
    }
    const db = Number(url.pathname.replace("/", "") || 0);
    if (Number.isInteger(db) && db > 0) {
      await this.command("SELECT", String(db));
    }
  }

  close(): void {
    this.socket?.end();
    this.socket = null;
  }

  async scan(cursor: string, match: string, count: number): Promise<{ cursor: string; keys: string[] }> {
    const result = await this.command("SCAN", cursor, "MATCH", match, "COUNT", String(count));
    if (!Array.isArray(result) || result.length !== 2 || !Array.isArray(result[1])) {
      throw new Error("invalid redis SCAN response");
    }

    return {
      cursor: String(result[0]),
      keys: result[1].map(String)
    };
  }

  async hgetall(key: string): Promise<Record<string, string>> {
    return this.parseHash(await this.command("HGETALL", key));
  }

  // Keep a single reader on the RESP stream. Even an expired hash has a
  // corresponding TTL reply that must be consumed before the next hash.
  async *hashesWithTtl(keys: readonly string[]) {
    const batchSize = 64;
    for (let offset = 0; offset < keys.length; offset += batchSize) {
      if (!this.socket) throw new Error("redis socket is not connected");
      const batch = keys.slice(offset, offset + batchSize);
      this.socket.write(batch.map(key => encodeCommand(["HGETALL", key]) + encodeCommand(["TTL", key])).join(""));
      for (const key of batch) {
        const raw = this.parseHash(await this.readResponse());
        const ttl = this.parseTtl(await this.readResponse());
        yield { key, raw, ttl };
      }
    }
  }

  private parseHash(result: RedisValue): Record<string, string> {
    if (!Array.isArray(result)) {
      return {};
    }

    const hash: Record<string, string> = {};
    for (let i = 0; i < result.length; i += 2) {
      hash[String(result[i])] = String(result[i + 1] ?? "");
    }

    return hash;
  }

  async ttl(key: string): Promise<number | null> {
    return this.parseTtl(await this.command("TTL", key));
  }

  private parseTtl(result: RedisValue): number | null {
    const ttl = Number(result);
    return Number.isFinite(ttl) ? ttl : null;
  }

  async del(key: string): Promise<number> {
    const result = await this.command("DEL", key);
    return Number(result);
  }

  async exists(key: string): Promise<boolean> {
    const result = await this.command("EXISTS", key);
    return Number(result) === 1;
  }

  async command(...args: string[]): Promise<RedisValue> {
    if (!this.socket) {
      throw new Error("redis socket is not connected");
    }

    this.socket.write(encodeCommand(args));
    return this.readResponse();
  }

  private async readResponse(): Promise<RedisValue> {
    for (;;) {
      const parsed = parseRedisValue(this.buffer);
      if (parsed) {
        this.buffer = this.buffer.subarray(parsed.bytes);
        return parsed.value;
      }

      await new Promise<void>((resolve, reject) => {
        const socket = this.socket;
        if (!socket || socket.destroyed) {
          reject(new Error("redis socket is closed"));
          return;
        }
        const onData = () => {
          cleanup();
          resolve();
        };
        const onError = (error: Error) => {
          cleanup();
          reject(error);
        };
        const onClose = () => onError(new Error("Redis connection closed"));
        const cleanup = () => {
          socket.off("data", onData);
          socket.off("error", onError);
          socket.off("close", onClose);
        };
        socket.once("data", onData);
        socket.once("error", onError);
        socket.once("close", onClose);
      });
    }
  }
}

type RedisValue = string | number | null | RedisValue[];

function encodeCommand(args: string[]): string {
  return `*${args.length}\r\n${args.map((arg) => `$${Buffer.byteLength(arg)}\r\n${arg}\r\n`).join("")}`;
}

function parseRedisValue(buffer: Buffer, offset = 0): { value: RedisValue; bytes: number } | null {
  if (offset >= buffer.length) {
    return null;
  }

  const type = String.fromCharCode(buffer[offset]);
  if (type === "+" || type === "-" || type === ":") {
    const line = readLine(buffer, offset + 1);
    if (!line) {
      return null;
    }
    if (type === "-") {
      throw new Error(line.value);
    }
    return {
      value: type === ":" ? Number(line.value) : line.value,
      bytes: line.nextOffset - offset
    };
  }

  if (type === "$") {
    const line = readLine(buffer, offset + 1);
    if (!line) {
      return null;
    }
    const length = Number(line.value);
    if (length < 0) {
      return { value: null, bytes: line.nextOffset - offset };
    }
    const end = line.nextOffset + length;
    if (buffer.length < end + 2) {
      return null;
    }
    return {
      value: buffer.subarray(line.nextOffset, end).toString("utf8"),
      bytes: end + 2 - offset
    };
  }

  if (type === "*") {
    const line = readLine(buffer, offset + 1);
    if (!line) {
      return null;
    }
    const count = Number(line.value);
    if (count < 0) {
      return { value: null, bytes: line.nextOffset - offset };
    }
    const values: RedisValue[] = [];
    let cursor = line.nextOffset;
    for (let i = 0; i < count; i += 1) {
      const parsed = parseRedisValue(buffer, cursor);
      if (!parsed) {
        return null;
      }
      values.push(parsed.value);
      cursor += parsed.bytes;
    }
    return {
      value: values,
      bytes: cursor - offset
    };
  }

  throw new Error(`unsupported redis response type: ${type}`);
}

function readLine(buffer: Buffer, offset: number): { value: string; nextOffset: number } | null {
  const end = buffer.indexOf("\r\n", offset);
  if (end < 0) {
    return null;
  }

  return {
    value: buffer.subarray(offset, end).toString("utf8"),
    nextOffset: end + 2
  };
}

function normalizeInvitation(key: string, raw: Record<string, string>, ttl: number | null): LegacyRedisInvitation {
  return {
    code: key.replace(/^invite:/, ""),
    key,
    quota: numberOrNull(raw.quota),
    remaining: numberOrNull(raw.remaining),
    expiresAt: numberOrNull(raw.expiresAt),
    creatorId: numberOrNull(raw.creatorId),
    creatorName: raw.creatorName ?? null,
    note: raw.note ?? null,
    createdAt: numberOrNull(raw.createdAt),
    ttl,
    raw
  };
}

function numberOrNull(value: string | undefined): number | null {
  if (value === undefined || value.trim() === "") {
    return null;
  }

  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : null;
}
