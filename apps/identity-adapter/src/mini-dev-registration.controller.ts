import { Body, Controller, Header, Headers, HttpCode, Inject, Post } from "@nestjs/common";
import { AccountRegistrationService } from "./account-registration.service.js";

@Controller("internal/account")
export class MiniDevRegistrationController {
  constructor(@Inject(AccountRegistrationService) private readonly registration: AccountRegistrationService) {}

  @Post("mini-dev-register")
  @HttpCode(200)
  @Header("Cache-Control", "no-store, private")
  register(
    @Body() payload: unknown,
    @Headers("x-identity-internal-token") token: string | undefined,
    @Headers("x-identity-shared-phase") phase: string | undefined
  ) {
    return this.registration.registerMiniDev(payload, token, phase);
  }
}
