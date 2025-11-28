import { createParamDecorator, ExecutionContext } from '@nestjs/common';
import { JwtPayloadWithRt } from 'src/auth/types/jwtPayload.type';

interface RequestWithUser {
  user: JwtPayloadWithRt;
}

export const GetCurrentUser = createParamDecorator(
  (data: keyof JwtPayloadWithRt | undefined, ctx: ExecutionContext) => {
    const request = ctx.switchToHttp().getRequest<RequestWithUser>();

    if (!data) {
      return request.user;
    }

    return request.user[data];
  },
);
