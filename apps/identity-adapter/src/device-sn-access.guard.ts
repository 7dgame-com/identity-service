import { CanActivate, ExecutionContext, ForbiddenException, Inject, Injectable, UnauthorizedException } from "@nestjs/common";
import { loadConfig } from "./config.js";
import { denyDeviceSnCredentialDerivation } from "./device-sn-source.js";
import { JwtIssuerService } from "./jwt-issuer.service.js";
import { LegacyIdentityReader } from "./legacy-identity.reader.js";
import { sharedSessionVersion } from "./shared-session-version.js";

// These handlers do not use a user JWT. A stale Authorization header must not
// block signing back in, refreshing with a valid refresh token or recovering an account.
const anonymous = new Set([
  "/v1/auth/login", "/v1/auth/refresh", "/v1/auth/logout", "/v1/auth/register",
  "/v1/wechat/register", "/v1/wechat/qrcode", "/v1/wechat/refresh",
  "/v1/password/request-reset", "/v1/password/verify-code", "/v1/password/reset",
  "/v1/plugin-user/check-invitation", "/v1/plugin-user/register", "/v1/plugin-user/register-send-code"
]);

/** Applies to every HTTP surface, including legacy-proxy account endpoints. */
@Injectable()
export class DeviceSnAccessGuard implements CanActivate {
  private readonly config = loadConfig();
  constructor(
    @Inject(JwtIssuerService) private readonly jwtIssuer: JwtIssuerService,
    @Inject(LegacyIdentityReader) private readonly legacyReader: LegacyIdentityReader
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<{
      headers: Record<string, string | undefined>; path?: string; url?: string; method: string; body?: Record<string, unknown>;
    }>();
    // Express routes are case-insensitive by default; the credential boundary must match them.
    const path = (request.path ?? request.url ?? "").split("?")[0].replace(/\/+$/, "").toLowerCase();
    const tokens = [request.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1]];
    if (path === "/internal/iam/plugin/verify-token" && typeof request.body?.token === "string") tokens.push(request.body.token);
    const checkVersion = this.config.sharedWritePhase !== "off" && !anonymous.has(path) &&
      (path.startsWith("/v1/") || path.startsWith("/internal/shared-user/") ||
        path.startsWith("/internal/iam/plugin/") || path === "/authorize" || path === "/userinfo");
    for (const raw of tokens) {
      const token = checkVersion ? raw?.trim() : raw;
      if (!token) continue;
      const device = hasDeviceSource(token);
      if (!device && !checkVersion) continue;
      let claims;
      try { claims = this.jwtIssuer.verifyAccessToken(token); }
      catch {
        if (!device) throw new UnauthorizedException();
        throw new UnauthorizedException({ code: "DEVICE_SN_SOURCE_INVALID", message: "Device access token is invalid." });
      }
      if (checkVersion) await sharedSessionVersion(this.config, claims.uid, claims.sessionVersion ?? 0);
      if (!device) continue;
      // A device is never an author. Do not query its binding on a human-only endpoint.
      if (path === "/internal/session/subject") throw new ForbiddenException();
      if (!claims.deviceSnId || claims.authMethod !== "device_sn") {
        throw new UnauthorizedException({ code: "DEVICE_SN_SOURCE_INVALID", message: "Device access token source is incomplete." });
      }
      // Disabled SN access may finish its <=3h lifetime; account elevation/deletion is immediate.
      await this.legacyReader.assertDeviceSnAuthorized(claims.deviceSnId, claims.uid, false);
      if (path === "/authorize" || path === "/token" ||
        (request.method !== "GET" && /^\/v1\/(?:password|email)(?:\/|$)/.test(path)) ||
        ["/v1/auth/register", "/v1/wechat/register", "/v1/plugin-user/register", "/v1/plugin-user/register-send-code"].includes(path)) {
        denyDeviceSnCredentialDerivation();
      }
    }
    return true;
  }
}

function hasDeviceSource(token: string): boolean {
  try {
    const payload = JSON.parse(Buffer.from(token.split(".")[1] ?? "", "base64url").toString("utf8"));
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
    // This only selects additional validation. Authorization always uses verified claims above.
    return "auth_method" in payload || "device_sn_id" in payload;
  } catch { return false; }
}
