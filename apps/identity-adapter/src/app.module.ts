import { Module } from "@nestjs/common";
import { SharedUserController } from "./shared-user.controller.js";
import { SharedUserService } from "./shared-user.service.js";
import { APP_GUARD, APP_INTERCEPTOR } from "@nestjs/core";
import { DeviceSnAccessGuard } from "./device-sn-access.guard.js";
import { AccountEmailRepository } from "./account-email.repository.js";
import { AccountEmailService } from "./account-email.service.js";
import { AccountInvitationService } from "./account-invitation.service.js";
import { AccountLifecycleController } from "./account-lifecycle.controller.js";
import { AccountLifecycleOperationRepository } from "./account-lifecycle-operation.repository.js";
import { AccountLifecycleService } from "./account-lifecycle.service.js";
import { AccountPasswordRepository } from "./account-password.repository.js";
import { AccountPasswordResetService } from "./account-password-reset.service.js";
import { AccountPasswordService } from "./account-password.service.js";
import { AccountRegistrationRepository } from "./account-registration.repository.js";
import { MiniDevRegistrationController } from "./mini-dev-registration.controller.js";
import { AccountRegistrationService } from "./account-registration.service.js";
import { AuthController } from "./auth.controller.js";
import { HealthController } from "./health.controller.js";
import { IamController } from "./iam.controller.js";
import { IamRepository } from "./iam.repository.js";
import { IamRoleWriteController } from "./iam-role-write.controller.js";
import { IamRoleWriteService } from "./iam-role-write.service.js";
import { IamOrganizationWriteController } from "./iam-organization-write.controller.js";
import { IamOrganizationWriteRepository } from "./iam-organization-write.repository.js";
import { IamOrganizationWriteService } from "./iam-organization-write.service.js";
import { IamService } from "./iam.service.js";
import { IdentityController } from "./identity.controller.js";
import { IdentitySessionRepository } from "./identity-session.repository.js";
import { InternalAuthController } from "./internal-auth.controller.js";
import { InternalSessionController } from "./internal-session.controller.js";
import { InvitationDiagnosticsController } from "./invitation-diagnostics.controller.js";
import { InvitationDiagnosticsService } from "./invitation-diagnostics.service.js";
import { InvitationIdentityRepository } from "./invitation-identity.repository.js";
import { InvitationImportService } from "./invitation-import.service.js";
import { InvitationLegacyRedisRepository } from "./invitation-legacy-redis.repository.js";
import { InvitationRecordRepository } from "./invitation-record.repository.js";
import { InvitationRedisReader } from "./invitation-redis.reader.js";
import { JwtIssuerService } from "./jwt-issuer.service.js";
import { LegacyIdentityReader } from "./legacy-identity.reader.js";
import { LegacySessionRevocationService } from "./legacy-session-revocation.service.js";
import { EmailDeliveryService } from "./email-delivery.service.js";
import { EmailChangeTokenRepository } from "./email-change-token.repository.js";
import { EmailVerificationChallengeRepository } from "./email-verification-challenge.repository.js";
import { LoginAuditController } from "./login-audit.controller.js";
import { LoginAuditRepository } from "./login-audit.repository.js";
import { LoginAuditService } from "./login-audit.service.js";
import { OidcAuthorizationCodeRepository } from "./oidc-authorization-code.repository.js";
import { OidcController } from "./oidc.controller.js";
import { OidcService } from "./oidc.service.js";
import { PasswordResetChallengeRepository } from "./password-reset-challenge.repository.js";
import { PluginUserPrimaryReadService } from "./plugin-user-primary-read.service.js";
import { PluginUserWriteOperationRepository } from "./plugin-user-write-operation.repository.js";
import { PluginUserReadonlyController } from "./plugin-user-readonly.controller.js";
import { PluginUserTemporaryAuthorizationController } from "./plugin-user-temporary-authorization.controller.js";
import { PluginUserTemporaryAuthorizationRepository } from "./plugin-user-temporary-authorization.repository.js";
import { PluginUserTemporaryAuthorizationService } from "./plugin-user-temporary-authorization.service.js";
import { PluginUserWriteController } from "./plugin-user-write.controller.js";
import { PluginUserWriteShadowService } from "./plugin-user-write-shadow.service.js";
import { PluginUserWriteService } from "./plugin-user-write.service.js";
import { ProfileWriteController } from "./profile-write.controller.js";
import { ProfileWriteOperationRepository } from "./profile-write-operation.repository.js";
import { ProfileWriteService } from "./profile-write.service.js";
import { TelemetryInterceptor } from "./telemetry.interceptor.js";
import { TokenIssuanceService } from "./token-issuance.service.js";
import { UsageBillingController } from "./usage-billing.controller.js";
import { UsageBillingRepository } from "./usage-billing.repository.js";
import { UsageBillingService } from "./usage-billing.service.js";

@Module({
  controllers: [
    HealthController,
    SharedUserController,
    IdentityController,
    LoginAuditController,
    AuthController,
    AccountLifecycleController,
    MiniDevRegistrationController,
    InvitationDiagnosticsController,
    InternalAuthController,
    InternalSessionController,
    IamController,
    IamRoleWriteController,
    IamOrganizationWriteController,
    PluginUserReadonlyController,
    PluginUserTemporaryAuthorizationController,
    PluginUserWriteController,
    ProfileWriteController,
    UsageBillingController,
    OidcController
  ],
  providers: [
    AccountLifecycleService,
    SharedUserService,
    AccountEmailRepository,
    AccountEmailService,
    {
      provide: AccountInvitationService,
      useFactory: (
        identityInvitations: InvitationIdentityRepository,
        legacyRedis: InvitationLegacyRedisRepository,
        redisReader: InvitationRedisReader,
        invitationRecords: InvitationRecordRepository,
        jwtIssuer: JwtIssuerService
      ) => new AccountInvitationService(identityInvitations, legacyRedis, redisReader, invitationRecords, jwtIssuer),
      inject: [
        InvitationIdentityRepository,
        InvitationLegacyRedisRepository,
        InvitationRedisReader,
        InvitationRecordRepository,
        JwtIssuerService
      ]
    },
    AccountLifecycleOperationRepository,
    AccountPasswordRepository,
    AccountPasswordResetService,
    AccountPasswordService,
    AccountRegistrationRepository,
    AccountRegistrationService,
    LegacyIdentityReader,
    LegacySessionRevocationService,
    IdentitySessionRepository,
    InvitationDiagnosticsService,
    InvitationIdentityRepository,
    InvitationImportService,
    InvitationLegacyRedisRepository,
    InvitationRecordRepository,
    InvitationRedisReader,
    JwtIssuerService,
    EmailDeliveryService,
    EmailChangeTokenRepository,
    EmailVerificationChallengeRepository,
    PasswordResetChallengeRepository,
    LoginAuditRepository,
    LoginAuditService,
    IamRepository,
    IamOrganizationWriteRepository,
    IamOrganizationWriteService,
    IamRoleWriteService,
    IamService,
    OidcAuthorizationCodeRepository,
    OidcService,
    UsageBillingRepository,
    UsageBillingService,
    PluginUserPrimaryReadService,
    PluginUserTemporaryAuthorizationRepository,
    PluginUserTemporaryAuthorizationService,
    PluginUserWriteOperationRepository,
    PluginUserWriteShadowService,
    PluginUserWriteService,
    ProfileWriteOperationRepository,
    ProfileWriteService,
    TokenIssuanceService,
    { provide: APP_GUARD, useClass: DeviceSnAccessGuard },
    { provide: APP_INTERCEPTOR, useClass: TelemetryInterceptor }
  ]
})
export class AppModule {}
