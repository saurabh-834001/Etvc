import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createEntityLockerMcpServer } from './mcp/dgft-sandbox-mcp-server.js';

const { server, prisma } = createEntityLockerMcpServer();

async function shutdown(signal: string): Promise<void> {
  console.error(`EntityLocker MCP server shutting down (${signal})`);
  await server.close();
  await prisma?.$disconnect();
  process.exit(0);
}

process.once('SIGTERM', () => void shutdown('SIGTERM'));
process.once('SIGINT', () => void shutdown('SIGINT'));

const transport = new StdioServerTransport();
await server.connect(transport);
