import 'dotenv/config';

function required(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}

const nodeEnv = process.env.NODE_ENV ?? 'development';
const port = Number(process.env.PORT ?? 3000);

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('Invalid PORT');
}

const kmsMasterKeyHex = required('KMS_MASTER_KEY_HEX', nodeEnv === 'production' ? undefined : '0'.repeat(64));
const vaultMasterKeyHex = required('VAULT_MASTER_KEY_HEX', nodeEnv === 'production' ? undefined : '0'.repeat(64));
const makerCheckerSecret = required('MAKER_CHECKER_SECRET', nodeEnv === 'production' ? undefined : 'x'.repeat(32));

for (const [name, value] of [
  ['KMS_MASTER_KEY_HEX', kmsMasterKeyHex],
  ['VAULT_MASTER_KEY_HEX', vaultMasterKeyHex],
] as const) {
  if (!/^[0-9a-fA-F]{64}$/.test(value)) throw new Error(`${name} must contain exactly 32 bytes of hexadecimal`);
}

if (makerCheckerSecret.length < 32) {
  throw new Error('MAKER_CHECKER_SECRET must contain at least 32 characters');
}

const statusWebhookSecret = required('STATUS_WEBHOOK_SECRET', nodeEnv === 'production' ? undefined : 'x'.repeat(32));
if (statusWebhookSecret.length < 32) {
  throw new Error('STATUS_WEBHOOK_SECRET must contain at least 32 characters');
}

const statusPrfSaltHex = process.env.STATUS_PRF_SALT_HEX;
if (nodeEnv === 'production' && (!statusPrfSaltHex || !/^[0-9a-fA-F]{64}$/.test(statusPrfSaltHex))) {
  throw new Error('STATUS_PRF_SALT_HEX must contain exactly 32 bytes of hexadecimal');
}

export const env = {
  port,
  host: process.env.HOST ?? '0.0.0.0',
  nodeEnv,
  databaseUrl: required('DATABASE_URL', nodeEnv === 'production' ? undefined : 'postgresql://postgres:postgres@localhost:5432/entitylocker?schema=public'),
  redisUrl: required('REDIS_URL', nodeEnv === 'production' ? undefined : 'redis://localhost:6379'),
  rabbitMqUrl: required('RABBITMQ_URL', nodeEnv === 'production' ? undefined : 'amqp://guest:guest@localhost:5672'),
  oidcIssuer: required('OIDC_ISSUER', nodeEnv === 'production' ? undefined : 'http://localhost:8080/realms/entitylocker'),
  oidcAudience: required('OIDC_AUDIENCE', nodeEnv === 'production' ? undefined : 'entitylocker-api'),
  oidcJwksUri: required('OIDC_JWKS_URI', nodeEnv === 'production' ? undefined : 'http://localhost:8080/realms/entitylocker/protocol/openid-connect/certs'),
  kmsMasterKeyHex,
  vaultMasterKeyHex,
  makerCheckerSecret,
  statusWebhookSecret,
  statusPrfSaltHex,
  trustAnchorJwkJson: process.env.TRUST_ANCHOR_JWK_JSON,
  otlpEndpoint: process.env.OTEL_EXPORTER_OTLP_ENDPOINT ?? 'http://localhost:4318',
};
