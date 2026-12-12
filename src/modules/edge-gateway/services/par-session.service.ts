import { randomBytes, randomUUID } from 'node:crypto';

export interface ParSessionInput {
  clientId: string;
  responseMode: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  nonce: string;
  dcqlQuery?: Record<string, unknown>;
}

export interface ParSession {
  requestUri: string;
  clientId: string;
  responseMode: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  nonce: string;
  dcqlQueryJson?: Record<string, unknown>;
  expiresAt: Date;
  consumedAt?: Date;
}

export class ParSessionService {
  constructor(private readonly prisma: any) {}

  async create(input: ParSessionInput, ttlSeconds = 90): Promise<ParSession> {
    if (!input.clientId || !input.codeChallenge || !input.nonce) throw new Error('INVALID_PAR_REQUEST');
    if (input.codeChallengeMethod !== 'S256') throw new Error('UNSUPPORTED_PKCE_METHOD');
    const session: ParSession = {
      requestUri: `urn:ietf:params:oauth:request_uri:${randomUUID()}:${randomBytes(12).toString('base64url')}`,
      clientId: input.clientId,
      responseMode: input.responseMode,
      codeChallenge: input.codeChallenge,
      codeChallengeMethod: input.codeChallengeMethod,
      nonce: input.nonce,
      dcqlQueryJson: input.dcqlQuery,
      expiresAt: new Date(Date.now() + ttlSeconds * 1000),
    };
    await this.prisma.parAuthorizationSession.create({ data: session });
    return session;
  }

  async consume(requestUri: string): Promise<ParSession | null> {
    const session = await this.prisma.parAuthorizationSession.findUnique({ where: { requestUri } });
    if (!session || session.consumedAt || session.expiresAt <= new Date()) return null;
    await this.prisma.parAuthorizationSession.update({
      where: { requestUri },
      data: { consumedAt: new Date() },
    });
    return session;
  }
}
