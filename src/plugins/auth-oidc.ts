import fp from 'fastify-plugin';
import { createHash } from 'node:crypto';
import { createRemoteJWKSet, jwtVerify, calculateJwkThumbprint, importJWK, type JWK } from 'jose';
import type { FastifyInstance, FastifyPluginAsync, FastifyReply, FastifyRequest } from 'fastify';

export interface AuthOidcOptions { issuer: string; audience: string; jwksUri: string }

declare module 'fastify' {
  interface FastifyRequest {
    principal: { sub: string; roles: string[]; tenantId?: string; authMethod: 'UNAUTHENTICATED' | 'OIDC_JWT' | 'DPOP_BOUND_JWT'; cnfJkt?: string };
  }
  interface FastifyInstance {
    authenticateToken(request: FastifyRequest, reply: FastifyReply): Promise<void>;
    requireRole(...allowedRoles: string[]): (request: FastifyRequest, reply: FastifyReply) => Promise<void>;
  }
}

const authPlugin: FastifyPluginAsync<AuthOidcOptions> = async (app, options) => {
  const keyResolver = createRemoteJWKSet(new URL(options.jwksUri));

  app.decorateRequest('principal', { sub: 'anonymous', roles: [], authMethod: 'UNAUTHENTICATED' });

  app.decorate('requireRole', (...allowedRoles: string[]) => {
    return async (request: FastifyRequest, reply: FastifyReply) => {
      if (request.principal.authMethod === 'UNAUTHENTICATED') {
        await (app.authenticateToken as (request: FastifyRequest, reply: FastifyReply) => Promise<void>)(request, reply);
        if (reply.sent) return;
      }
      if (request.principal.authMethod !== 'DPOP_BOUND_JWT') {
        return reply.status(403).send({ error: 'FORBIDDEN', code: 'DPOP_REQUIRED', traceId: request.traceId });
      }
      const allowed = request.principal.roles.some((role) => allowedRoles.includes(role));
      if (!allowed) {
        return reply.status(403).send({ error: 'FORBIDDEN', code: 'INSUFFICIENT_ROLE_SCOPE', requiredRoles: allowedRoles, traceId: request.traceId });
      }
    };
  });

  app.decorate('authenticateToken', async (request, reply) => {
    if (request.principal.authMethod !== 'UNAUTHENTICATED') return;
    try {
      const authorization = request.headers.authorization;
      if (!authorization) throw new Error('MISSING_AUTHORIZATION_HEADER');
      const match = /^Bearer ([A-Za-z0-9._~-]+)$/.exec(authorization) ?? /^DPoP ([A-Za-z0-9._~-]+)$/.exec(authorization);
      if (!match) throw new Error('UNSUPPORTED_AUTHORIZATION_SCHEME');
      const isDpop = authorization.startsWith('DPoP ');
      const token = match[1];
      const { payload } = await jwtVerify(token, keyResolver, { issuer: options.issuer, audience: options.audience });

      if (isDpop) {
        const proof = typeof request.headers.dpop === 'string' ? request.headers.dpop : '';
        const parts = proof.split('.');
        if (parts.length !== 3) throw new Error('MALFORMED_DPOP_JWT');
        const protectedHeader = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as { typ?: string; alg?: string; jwk?: JWK };
        if (protectedHeader.typ !== 'dpop+jwt' || !protectedHeader.jwk) throw new Error('INVALID_DPOP_HEADER');
        const dpopKey = await importJWK(protectedHeader.jwk, protectedHeader.alg ?? 'ES256');
        const { payload: dpop } = await jwtVerify(proof, dpopKey, { algorithms: ['ES256', 'ES384', 'EdDSA'] });
        const now = Math.floor(Date.now() / 1000);
        if (typeof dpop.iat !== 'number' || dpop.iat < now - 60 || dpop.iat > now + 60) throw new Error('DPOP_PROOF_FRESHNESS_INVALID');
        if (typeof dpop.exp === 'number' && dpop.exp < now) throw new Error('DPOP_PROOF_EXPIRED');
        if (dpop.htm !== request.method) throw new Error('DPOP_HTM_MISMATCH');
        const htu = `${request.protocol}://${request.host}${request.url.split('?')[0]}`;
        if (dpop.htu !== htu) throw new Error('DPOP_HTU_MISMATCH');
        const ath = createHash('sha256').update(token).digest('base64url');
        if (dpop.ath !== ath) throw new Error('DPOP_ATH_MISMATCH');
        if (typeof dpop.jti !== 'string' || !dpop.jti) throw new Error('DPOP_MISSING_JTI');
        if (!await app.nonceGuard.consumeDpopJti(dpop.jti)) throw new Error('DPOP_JTI_REPLAY_DETECTED');
        const thumbprint = await calculateJwkThumbprint(protectedHeader.jwk);
        const cnf = payload.cnf as { jkt?: string } | undefined;
        if (cnf?.jkt && cnf.jkt !== thumbprint) throw new Error('DPOP_CNF_JKT_MISMATCH');
        request.principal = { sub: String(payload.sub ?? 'unknown'), roles: extractRoles(payload), tenantId: extractTenant(payload), authMethod: 'DPOP_BOUND_JWT', cnfJkt: thumbprint };
      } else {
        const cnf = payload.cnf as { jkt?: string } | undefined;
        if (cnf?.jkt) throw new Error('TOKEN_REQUIRES_DPOP_PROOF');
        request.principal = { sub: String(payload.sub ?? 'unknown'), roles: extractRoles(payload), tenantId: extractTenant(payload), authMethod: 'OIDC_JWT' };
      }
    } catch (error) {
      return reply.status(401).send({ error: 'UNAUTHORIZED', code: error instanceof Error ? error.message : 'TOKEN_VERIFICATION_FAILED', traceId: request.traceId });
    }
  });
};

function extractTenant(payload: Record<string, unknown>): string | undefined {
  for (const key of ['tenant_id', 'tenantId', 'org_id', 'organization']) {
    if (typeof payload[key] === 'string') return payload[key] as string;
  }
  return undefined;
}

function extractRoles(payload: Record<string, unknown>): string[] {
  if (Array.isArray(payload.roles)) return payload.roles.filter((role): role is string => typeof role === 'string');
  if (typeof payload.scope === 'string') return payload.scope.split(/\s+/).filter(Boolean);
  return [];
}

export default fp(authPlugin, { name: 'auth-oidc-plugin' });
