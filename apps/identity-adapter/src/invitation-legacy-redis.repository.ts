import { Injectable } from "@nestjs/common";
import { claimRedisInvitation, type InvitationClaim } from "./invitation-claim.js";
import { loadConfig } from "./config.js";
import { RedisClient } from "./invitation-redis.reader.js";

@Injectable()
export class InvitationLegacyRedisRepository {
  private readonly config = loadConfig();

  isConfigured(): boolean {
    return Boolean(this.config.invitationDiagnostics.redisUrl);
  }

  async create(input: InvitationClaim): Promise<boolean> {
    const client = await this.client();
    try {
      const ttl = Math.max(1, input.expiresAt - Math.floor(Date.now() / 1000));
      return await claimRedisInvitation(client, input, ttl);
    } finally {
      client.close();
    }
  }

  async exists(code: string): Promise<boolean> {
    const client = await this.client();
    try {
      return client.exists(keyForCode(code));
    } finally {
      client.close();
    }
  }

  async delete(code: string): Promise<boolean> {
    const client = await this.client();
    try {
      return (await client.del(keyForCode(code))) > 0;
    } finally {
      client.close();
    }
  }

  private async client(): Promise<RedisClient> {
    if (!this.config.invitationDiagnostics.redisUrl) {
      throw new Error("legacy invitation Redis is not configured");
    }

    const client = new RedisClient(this.config.invitationDiagnostics.redisUrl);
    await client.connect();
    return client;
  }
}

function keyForCode(code: string): string {
  return `invite:${code}`;
}
