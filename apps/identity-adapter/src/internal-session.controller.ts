import { timingSafeEqual } from "node:crypto";
import type { IncomingMessage } from "node:http";
import {
  Controller, ForbiddenException, Get, Header, Inject, Req, ServiceUnavailableException, UnauthorizedException
} from "@nestjs/common";
import { loadConfig } from "./config.js";
import { JwtIssuerService } from "./jwt-issuer.service.js";
import { LegacyIdentityReader } from "./legacy-identity.reader.js";
import { sharedSessionVersion } from "./shared-session-version.js";

@Controller("internal/session")
export class InternalSessionController {
  private readonly config = loadConfig();

  constructor(
    @Inject(JwtIssuerService) private readonly jwt: JwtIssuerService,
    @Inject(LegacyIdentityReader) private readonly users: LegacyIdentityReader
  ) {}

  @Get("subject")
  @Header("Cache-Control", "no-store")
  async subject(@Req() req: IncomingMessage) {
    const { aiuiServiceKey: key, sharedWritePhase, jwt } = this.config;
    if (sharedWritePhase !== "access" || !jwt.issuer || !jwt.audience || !key || !/^[\x21-\x7e]{32,256}$/.test(key)) {
      throw new ServiceUnavailableException();
    }
    // Node normally discards duplicate Authorization headers. Only accept one
    // credential of each kind, even when the first value is otherwise valid.
    const headers = req.headersDistinct;
    const keys = headers["x-aiui-service-key"];
    if (keys?.length !== 1 || Buffer.byteLength(keys[0]) !== Buffer.byteLength(key) ||
        !timingSafeEqual(Buffer.from(keys[0]), Buffer.from(key))) throw new ForbiddenException();
    const auth = headers.authorization;
    const token = auth?.length === 1 && /^Bearer ([a-zA-Z0-9_.-]{1,6000})$/i.exec(auth[0])?.[1];
    if (!token) throw new UnauthorizedException();
    let session;
    try {
      session = this.jwt.verifyAccessToken(token, { requireSession: true });
    } catch (error) {
      if (error instanceof ServiceUnavailableException) throw new ServiceUnavailableException();
      throw new UnauthorizedException();
    }
    if (session.authMethod || session.deviceSnId) throw new ForbiddenException();
    // This internal route is outside the global guard's version-check list.
    await sharedSessionVersion(this.config, session.uid, session.sessionVersion ?? 0);
    let organizationIds;
    try {
      organizationIds = await this.users.activeSessionOrganizations(session.uid);
    } catch {
      throw new ServiceUnavailableException();
    }
    if (!organizationIds) throw new UnauthorizedException();
    return { userId: session.uid, sessionKind: "human", organizationIds };
  }
}
