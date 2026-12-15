import { afterEach, describe, expect, it } from 'vitest';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { createEntityLockerMcpServer, redactSensitiveResponse } from '../src/mcp/dgft-sandbox-mcp-server.js';

afterEach(() => {
  delete process.env.ENTITYLOCKER_MCP_MODE;
  delete process.env.ENTITYLOCKER_MCP_PARTNER_TOKEN;
  delete process.env.DATABASE_URL;
});

describe('EntityLocker DGFT and Sandbox MCP server', () => {
  it('redacts secrets recursively while preserving safe transaction fields', () => {
    const result = redactSensitiveResponse({
      status: 'TOKEN_ISSUED',
      grants: { nested: { access_token: 'secret-token', pre_authorized_code: 'secret-code' } },
      wallet_receipt: 'secret-receipt',
    });
    expect(result.status).toBe('TOKEN_ISSUED');
    expect(JSON.stringify(result)).not.toContain('secret-token');
    expect(JSON.stringify(result)).not.toContain('secret-code');
    expect(JSON.stringify(result)).not.toContain('secret-receipt');
  });

  it('advertises the complete DGFT and sandbox tool inventory', async () => {
    process.env.ENTITYLOCKER_MCP_MODE = 'sandbox';
    const { server } = createEntityLockerMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'entitylocker-mcp-list-test', version: '1.0.0' });
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    const result = await client.listTools();
    const names = result.tools.map((tool) => tool.name);
    expect(names).toContain('dgft_request_key_challenge');
    expect(names).toContain('dgft_complete_wallet_connection');
    expect(names).toContain('dgft_redeem_pre_authorized_code');
    expect(names).toContain('dgft_issue_credential');
    expect(names).toContain('dgft_complete_issuance');
    expect(names).toContain('dgft_resolve_iec_did');
    await client.close();
    await server.close();
  });

  it('issues, verifies and lists sandbox credentials', async () => {
    process.env.ENTITYLOCKER_MCP_MODE = 'sandbox';
    const { server, prisma } = createEntityLockerMcpServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'entitylocker-mcp-test', version: '1.0.0' });
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    const issued = await client.callTool({
      name: 'sandbox_issue_sd_jwt',
      arguments: {
        subjectDid: 'did:web:sandbox.entitylocker.io:entities:aster-foundry',
        jurisdiction: 'IN',
        registrationId: 'U74999IN2026PLC123456',
      },
    });
    const issuedText = (issued.content?.[0] as { text: string }).text;
    const issuedJson = JSON.parse(issuedText);
    const credentialId = issuedJson.credential.id;

    const verified = await client.callTool({ name: 'sandbox_verify_sd_jwt', arguments: { credentialId } });
    expect(JSON.parse((verified.content?.[0] as { text: string }).text).valid).toBe(true);

    const listed = await client.callTool({ name: 'sandbox_list_credentials', arguments: {} });
    const listedJson = JSON.parse((listed.content?.[0] as { text: string }).text);
    expect(listedJson.credentials).toHaveLength(1);

    await client.close();
    await server.close();
    await prisma?.$disconnect();
  });

  it('blocks partner tools outside a ready partner configuration', () => {
    process.env.ENTITYLOCKER_MCP_MODE = 'sandbox';
    expect(() => createEntityLockerMcpServer()).not.toThrow();

    process.env.ENTITYLOCKER_MCP_MODE = 'partner';
    delete process.env.ENTITYLOCKER_MCP_PARTNER_TOKEN;
    delete process.env.DATABASE_URL;
    expect(() => createEntityLockerMcpServer()).toThrow('PARTNER_TOKEN_NOT_CONFIGURED');
  });
});
