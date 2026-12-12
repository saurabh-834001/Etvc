import { randomUUID, randomBytes } from 'node:crypto';

export interface DcqlQuery {
  credentials: Array<{ id: string; format: string; meta?: Record<string, unknown>; claims?: Array<Record<string, unknown>> }>;
}

export class OpenId4VpSessionService {
  private readonly sessions = new Map<string, { clientId: string; nonce: string; audience: string; dcqlQuery: DcqlQuery; expiresAt: number; consumed: boolean }>();

  constructor(private readonly prisma?: any) {}

  async create(params: { clientId: string; audience: string; dcqlQuery: DcqlQuery; ttlSeconds?: number }) {
    if (!params.clientId || !params.audience) throw new Error('INVALID_AUTHORIZATION_REQUEST');
    if (!Array.isArray(params.dcqlQuery?.credentials) || params.dcqlQuery.credentials.length === 0) {
      throw new Error('DCQL_CREDENTIALS_REQUIRED');
    }
    for (const credential of params.dcqlQuery.credentials) {
      if (!credential.id || !credential.format) throw new Error('INVALID_DCQL_CREDENTIAL_QUERY');
    }

    const nonce = randomBytes(24).toString('base64url');
    const requestUri = `urn:ietf:params:oauth:request_uri:${randomUUID()}`;
    const expiresAt = Date.now() + (params.ttlSeconds ?? 300) * 1000;
    this.sessions.set(requestUri, { clientId: params.clientId, nonce, audience: params.audience, dcqlQuery: params.dcqlQuery, expiresAt, consumed: false });

    if (this.prisma) {
      await this.prisma.parAuthorizationSession.create({
        data: {
          requestUri,
          clientId: params.clientId,
          responseMode: 'direct_post.jwt',
          codeChallenge: randomUUID(),
          codeChallengeMethod: 'NONE',
          nonce,
          dcqlQueryJson: params.dcqlQuery,
          expiresAt: new Date(expiresAt),
        },
      });
    }

    return { requestUri, nonce, responseMode: 'direct_post.jwt', expiresIn: params.ttlSeconds ?? 300 };
  }

  async consume(requestUri: string, nonce: string, audience: string): Promise<DcqlQuery> {
    if (this.prisma) {
      const stored = await this.prisma.parAuthorizationSession.findUnique({ where: { requestUri } });
      if (!stored || stored.consumedAt || stored.expiresAt <= new Date()) throw new Error('AUTHORIZATION_REQUEST_INVALID_EXPIRED_OR_CONSUMED');
      if (stored.nonce !== nonce) throw new Error('NONCE_MISMATCH');
      if (stored.clientId !== audience) throw new Error('AUDIENCE_MISMATCH');
      const claimed = await this.prisma.parAuthorizationSession.updateMany({
        where: { requestUri, consumedAt: null, expiresAt: { gt: new Date() } },
        data: { consumedAt: new Date() },
      });
      if (claimed.count !== 1) throw new Error('AUTHORIZATION_REQUEST_INVALID_OR_CONSUMED');
      return stored.dcqlQueryJson as DcqlQuery;
    }

    const session = this.sessions.get(requestUri);
    if (!session || session.consumed) throw new Error('AUTHORIZATION_REQUEST_INVALID_OR_CONSUMED');
    if (session.expiresAt <= Date.now()) throw new Error('AUTHORIZATION_REQUEST_EXPIRED');
    if (session.nonce !== nonce) throw new Error('NONCE_MISMATCH');
    if (session.audience !== audience) throw new Error('AUDIENCE_MISMATCH');
    session.consumed = true;
    return session.dcqlQuery;
  }
}
