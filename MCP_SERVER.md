# EntityLocker DGFT and Sandbox MCP Server

This server exposes EntityLocker sandbox operations and controlled DGFT partner operations through the Model Context Protocol.

## Launch

Sandbox mode:

```bash
npm run mcp:sandbox
```

Partner mode:

```bash
ENTITYLOCKER_MCP_MODE=partner \
ENTITYLOCKER_MCP_PARTNER_TOKEN=replace-with-partner-launch-secret \
ENTITYLOCKER_MCP_PARTNER_ORIGIN=https://partner.example \
DATABASE_URL='postgresql://...' \
REDIS_URL='redis://...' \
npm run mcp:partner
```

The server uses stdio and is intended for local or network-isolated MCP clients. It is not exposed as an unauthenticated HTTP endpoint.

## Modes

### Sandbox

Sandbox tools are local, in-memory and isolated from DGFT partner state:

- `sandbox_issue_sd_jwt`
- `sandbox_verify_sd_jwt`
- `sandbox_revoke_credential`
- `sandbox_list_credentials`

### Partner

Partner tools require:

- `ENTITYLOCKER_MCP_MODE=partner`
- `ENTITYLOCKER_MCP_PARTNER_TOKEN`
- `DATABASE_URL`

Available partner tools:

- `dgft_create_wallet_connection`
- `dgft_get_wallet_connection`
- `dgft_get_wallet_connection_status`
- `dgft_request_key_challenge`
- `dgft_complete_wallet_connection`
- `dgft_create_credential_offer`
- `dgft_get_credential_offer`
- `dgft_redeem_pre_authorized_code`
- `dgft_issue_nonce`
- `dgft_issue_credential`
- `dgft_complete_issuance`
- `dgft_get_issuance_status`
- `dgft_resolve_iec_did`

## MCP Resource

- `entitylocker://mcp/capabilities`

## MCP Prompt

- `partner_dgft_diagnostics`

## Security Rules

The server rejects partner launch mode unless partner readiness variables are configured.

Pre-authorized-code redemption returns an opaque `mcpTransactionId`. The bearer access token remains in server memory for the OID4VCI nonce and credential tools and is never returned.

It never returns:

- private keys
- issuer private keys
- wallet receipt bodies
- bearer access tokens
- MCP bearer transaction lookup values outside the opaque transaction ID
- pre-authorized codes
- access tokens

It also separates sandbox credential state from PostgreSQL DGFT state.

Partner deployment should additionally restrict process launch, MCP client allowlists, stdout/stderr access and host filesystem/network reachability.
