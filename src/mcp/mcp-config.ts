export type McpEnvironment = 'sandbox' | 'partner';

export interface McpConfig {
  environment: McpEnvironment;
  partnerOrigin: string;
  partnerTokenConfigured: boolean;
  databaseConfigured: boolean;
  redisConfigured: boolean;
}

export function loadMcpConfig(): McpConfig {
  const environmentValue = process.env.ENTITYLOCKER_MCP_MODE ?? 'sandbox';
  if (environmentValue !== 'sandbox' && environmentValue !== 'partner') {
    throw new Error('ENTITYLOCKER_MCP_MODE must be sandbox or partner');
  }

  return {
    environment: environmentValue,
    partnerOrigin: process.env.ENTITYLOCKER_MCP_PARTNER_ORIGIN ?? 'unconfigured',
    partnerTokenConfigured: Boolean(process.env.ENTITYLOCKER_MCP_PARTNER_TOKEN),
    databaseConfigured: Boolean(process.env.DATABASE_URL),
    redisConfigured: Boolean(process.env.REDIS_URL),
  };
}

export function assertPartnerReady(config: McpConfig): void {
  if (config.environment !== 'partner') throw new Error('PARTNER_MODE_REQUIRED');
  if (!config.partnerTokenConfigured) throw new Error('PARTNER_TOKEN_NOT_CONFIGURED');
  if (!config.databaseConfigured) throw new Error('PARTNER_DATABASE_NOT_CONFIGURED');
  if (!config.redisConfigured) throw new Error('PARTNER_REDIS_NOT_CONFIGURED');
}
