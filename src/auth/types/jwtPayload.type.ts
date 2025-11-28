export type JwtPayload = {
  sub: string;
  login: string;
};

export type JwtPayloadWithRt = JwtPayload & { refreshToken: string };
