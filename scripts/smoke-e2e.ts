const baseUrl = process.env.SMOKE_BASE_URL ?? 'http://127.0.0.1:3000';

const health = await fetch(`${baseUrl}/health`).then((response) => response.json());
if (health.status !== 'ok') throw new Error('Health check failed');

const cnonceResponse = await fetch(`${baseUrl}/v2/cnonce`);
const cnonce = await cnonceResponse.json() as { cNonce: string };
if (!cnonce.cNonce) throw new Error('CNonce issuance failed');

console.log(JSON.stringify({ health, cNonceIssued: true }));
