import { Controller, HttpCode, Inject, Post, Req, Res } from "@nestjs/common";
import { SharedUserService, type SharedRequest, type SharedResponse } from "./shared-user.service.js";

@Controller("internal/shared-user")
export class SharedUserController {
  constructor(@Inject(SharedUserService) private readonly shared: SharedUserService) {}

  @Post("execute")
  @HttpCode(200)
  execute(@Req() req: SharedRequest, @Res({ passthrough: true }) res: SharedResponse) {
    return this.shared.executeInternal(req, res);
  }

  @Post("authorize")
  @HttpCode(200)
  authorize(@Req() req: SharedRequest) {
    return this.shared.checkInternal(req);
  }
}
