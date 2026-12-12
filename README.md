# EntityLocker Platform

Production-oriented modular monolith for enterprise Verifiable Credentials.

## Production startup

1. Copy `.env.example` to `.env` and replace every placeholder secret.
2. Start infrastructure:
   ```bash
   docker compose up -d postgres redis rabbitmq
   ```
3. Generate and migrate the database:
   ```bash
   npm install
   npm run prisma:generate
   npm run prisma:migrate
   ```
4. Run verification:
   ```bash
   npm run typecheck
   npm test
   npm run build
   ```
5. Start the API:
   ```bash
   npm start
   ```

## Endpoints

- `GET /health/live` - process liveness
- `GET /health/ready` - PostgreSQL and Redis readiness
- `GET /v2/cnonce` - issue a replay nonce
- `POST /v2/presentations/verify` - verify a presentation (OIDC/DPoP bearer required)
- `POST /v2/keys` - generate an active envelope key (OIDC/DPoP bearer required)
- `POST /v2/signing-policy/evaluate` - evaluate a DSA policy (OIDC/DPoP bearer required)
- `GET /.well-known/did.json` - public DID document
- `GET /v2/categories` - list active credential categories
- `POST /v2/categories` - create a tenant-independent credential category
- `GET /v2/categories/:code/credentials?tenantDid=...&cursor=...&limit=50` - cursor-paginate category credentials at scale
- `POST /v1/credentials/issue` - issue VC 1.1 JSON-LD and `application/jwt` credentials with Ed25519
- `POST /v1/presentations/verify` - verify legacy VC 1.1 credentials
- `POST /v1/presentations/exchange` - DIF Presentation Exchange for V1 clients
- `POST /v2/presentation-definition/reject` - apply strict or negotiate-fallback version policy
- `POST /v2/vci/offers` - create OpenID4VCI pre-authorized credential offers
- `POST /v2/vci/token` - consume one-time pre-authorized grants
- `POST /v2/vp/dcql/request` - create DCQL/`direct_post.jwt` presentation sessions
- `POST /v2/vp/dcql/consume` - consume nonce-audience-bound presentation sessions
- `POST /v2/status/merkle/prove` - generate RFC 9162 Merkle inclusion proofs
- `POST /v2/status/bbs/disclose` - create BBS selective-disclosure proofs
- `POST /v2/offline/sobe/create` - create a 24-hour authenticated SOBE-V2 bundle
- `POST /v2/offline/sobe/verify` - verify an offline SOBE-V2 bundle
- `POST /v2/profiles/mdoc-cose/issue` - create P-256 COSE_Sign1 mso_mdoc credentials
- `POST /v2/profiles/mdoc-cose/verify` - verify P-256 COSE_Sign1 mso_mdoc credentials
- `POST /v2/vault/certificates/verify-chain` - validate certificate-chain issuer linkage and validity

Credential categories support `HOT`, `WARM`, and `COLD` storage tiers, category retention policy, tenant binding, and composite tenant/category/status/time indexes.

## DGFT wallet integration

Component 08 provides a source-neutral external integration registry and a DGFT adapter. The implementation exposes the `/UAT_CP/btn/wallet-connections`, `/UAT_CP/btn/dia-issuance`, `/UAT_CP/oid4vci`, `/UAT_CP/iec/{iec}/did.json`, and OIDC metadata routes. Wallet and issuance state is persisted, replay/idempotency guarded, terminal-state constrained, and owner-bound.

Run migrations in order, including `202612120003_external_integrations`, before starting DGFT routes.

## Security configuration

Production startup fails when required secrets or master keys are missing or malformed. `OIDC_JWKS_URI` must point to the issuer JWKS endpoint. PostgreSQL and Redis are mandatory readiness dependencies.

## Interactive sandbox

Run the standalone in-memory sandbox without PostgreSQL, Redis, RabbitMQ, Docker, or OIDC infrastructure:

```bash
npm install
npm run sandbox
```

Open `http://localhost:4173`. The sandbox includes issuer, enterprise wallet, verifier, delegation, status, key management, certificate vault, activity, and metrics workflows. Sandbox state resets when the process restarts.

# Etvc
