const content = document.querySelector('#content');
const modalBackdrop = document.querySelector('#modalBackdrop');

const icon = (name) => `<i data-lucide="${name}"></i>`;
const escapeHtml = (value) => String(value ?? '').replace(/[&<>'"]/g, (char) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', "'": '&#39;', '"': '&quot;' })[char]);
const shortDid = (value) => value?.length > 38 ? `${value.slice(0, 22)}...${value.slice(-12)}` : value;
const timeAgo = (iso) => {
  const minutes = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 60000));
  if (!minutes) return 'Just now';
  if (minutes < 60) return `${minutes}m ago`;
  return `${Math.floor(minutes / 60)}h ago`;
};

async function api(path, options = {}) {
  const response = await fetch(path, { headers: { 'Content-Type': 'application/json', ...(options.headers || {}) }, ...options });
  if (!response.ok) throw new Error(await response.text());
  return response.json();
}

function refreshIcons() {
  if (window.lucide) window.lucide.createIcons({ attrs: { 'stroke-width': 1.8 } });
}

function toast(title, detail) {
  const region = document.querySelector('#toastRegion');
  const node = document.createElement('div');
  node.className = 'toast';
  node.innerHTML = `${icon('circle-check')}<div><strong>${escapeHtml(title)}</strong><small>${escapeHtml(detail)}</small></div>`;
  region.append(node);
  refreshIcons();
  setTimeout(() => node.remove(), 3800);
}

function openModal(title, eyebrow, body) {
  document.querySelector('#modalTitle').textContent = title;
  document.querySelector('#modalEyebrow').textContent = eyebrow;
  document.querySelector('#modalBody').innerHTML = body;
  modalBackdrop.hidden = false;
  refreshIcons();
}

function closeModal() { modalBackdrop.hidden = true; }
document.querySelector('#modalClose').addEventListener('click', closeModal);
modalBackdrop.addEventListener('click', (event) => { if (event.target === modalBackdrop) closeModal(); });

document.querySelector('#menuButton').addEventListener('click', () => document.querySelector('#sidebar').classList.toggle('open'));
document.querySelectorAll('.nav-item').forEach((button) => button.addEventListener('click', () => {
  document.querySelectorAll('.nav-item').forEach((item) => item.classList.remove('active'));
  button.classList.add('active');
  document.querySelector('#sidebar').classList.remove('open');
  renderView(button.dataset.view);
  history.replaceState(null, '', `#${button.dataset.view}`);
}));

async function renderOverview() {
  const data = await api('/api/overview');
  content.innerHTML = `
    <div class="page-header">
      <div><span class="eyebrow">Sandbox control plane</span><h1>Good morning, Saurabh</h1></div>
      <div class="header-actions"><button class="btn" data-action="docs">${icon('book-open')}<span>Documentation</span></button><button class="btn btn-primary" data-action="issue">${icon('plus')}<span>Issue credential</span></button></div>
    </div>
    <div class="metrics">
      ${metric('Credentials', data.totals.credentials, 'badge-check', 'Across enterprise wallet')}
      ${metric('Active delegations', data.totals.delegations, 'users-round', 'Time-bounded authorisations')}
      ${metric('Verifications', data.totals.verifications, 'scan-search', 'OpenID4VP presentation jobs')}
      ${metric('Managed keys', data.totals.keys, 'key-round', 'Classical + post-quantum')}
    </div>
    <div class="dashboard-grid">
      <div class="panel"><div class="panel-header"><h2>Recent activity</h2><button class="text-button" data-view="activity">View all</button></div><div class="activity-list">${activityRows(data.activity)}</div></div>
      <div class="panel"><div class="panel-header"><h2>Sandbox protocols</h2><span class="status-pill">Healthy</span></div><div class="protocol-list">
        ${protocolRow('file-key-2', 'OpenID4VCI 1.0', 'Credential issuance')}
        ${protocolRow('scan-line', 'OpenID4VP 1.0', 'DCQL presentation')}
        ${protocolRow('fingerprint', 'DID:Web', 'Canonical resolution')}
        ${protocolRow('shield-check', 'Federation', 'Trust Mark validation')}
      </div></div>
    </div>`;
  refreshIcons();
  bindCommonActions();
}

function metric(label, value, iconName, foot) { return `<div class="metric"><div class="metric-top"><span>${label}</span><span class="metric-icon">${icon(iconName)}</span></div><div class="metric-value">${value}</div><div class="metric-foot">${foot}</div></div>`; }
function protocolRow(iconName, title, detail) { return `<div class="protocol-row"><span class="protocol-icon">${icon(iconName)}</span><div><strong>${title}</strong><small>${detail}</small></div><span class="status-pill">Live</span></div>`; }
function activityRows(items) {
  if (!items.length) return `<div class="empty-state"><div>${icon('activity')}<strong>No activity yet</strong><small>Issue a credential or run a verification to begin.</small></div></div>`;
  return items.map((item) => `<div class="activity-row"><span class="activity-icon">${icon(item.type === 'credential' ? 'badge-check' : item.type === 'verification' ? 'scan-search' : item.type === 'key' ? 'key-round' : item.type === 'delegation' ? 'users-round' : item.type === 'status' ? 'list-checks' : 'activity')}</span><div><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.detail)}</small></div><time>${timeAgo(item.createdAt)}</time></div>`).join('');
}

async function renderV1Compatibility() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Backward compatibility</span><h1>V1 compatibility</h1></div><button class="btn btn-primary" id="issueV1">${icon('archive-restore')}<span>Issue V1 credential</span></button></div><div class="workspace-grid"><div class="panel"><div class="panel-header"><h2>V1 protocol pipeline</h2><span class="status-pill">VC 1.1 Legacy</span></div><div class="protocol-list"><div class="protocol-row"><span class="protocol-icon">${icon('braces')}</span><div><strong>W3C VC 1.1</strong><small>JSON-LD credential syntax</small></div><span class="status-pill">Supported</span></div><div class="protocol-row"><span class="protocol-icon">${icon('signature')}</span><div><strong>Ed25519</strong><small>Legacy EdDSA signature suite</small></div><span class="status-pill">Supported</span></div><div class="protocol-row"><span class="protocol-icon">${icon('messages-square')}</span><div><strong>Presentation Exchange</strong><small>DIF PEX remains available on /v1</small></div><span class="status-pill">Supported</span></div><div class="protocol-row"><span class="protocol-icon">${icon('shield-check')}</span><div><strong>Bitstring Status List</strong><small>VC 2.0 status compatibility</small></div><span class="status-pill">Supported</span></div></div></div><div class="panel"><div class="panel-header"><h2>Version policy</h2><span class="status-pill">Strict</span></div><div class="form-panel"><div class="field"><label>Negotiation policy</label><select id="v1Policy"><option value="strict">Strict</option><option value="negotiate-fallback">Negotiate fallback</option></select></div><div class="token-box" id="v1Preview">{\n  "@context": ["https://www.w3.org/2018/credentials/v1"],\n  "type": ["VerifiableCredential", "EnterpriseRegistrationCredential"],\n  "issuer": "did:web:sandbox.entitylocker.io:issuers:legacy-registry",\n  "credentialSubject": { "id": "did:web:sandbox.entitylocker.io:entities:aster-foundry" }\n}</div></div></div></div>`;
  refreshIcons();
  document.querySelector('#issueV1').addEventListener('click', async () => {
    const issued = await api('/api/v1/credentials/issue', { method: 'POST', body: JSON.stringify({ entityName: 'Aster Foundry Ltd.' }) });
    document.querySelector('#v1Preview').textContent = JSON.stringify(issued.credential, null, 2);
    toast('V1 credential issued', 'VC 1.1 JSON-LD and application/jwt preview ready');
  });
}

async function renderIssuer() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Credential issuer</span><h1>Issue a credential</h1></div><div class="header-actions"><button class="btn" data-action="catalog">${icon('library')}<span>Catalog</span></button><button class="btn btn-primary" id="issueCredential">${icon('plus')}<span>Issue credential</span></button></div></div><div class="workspace-grid"><div class="panel form-panel"><div class="form-grid">
    ${field('entityName', 'Legal entity name', 'Aster Foundry Ltd.')}${field('jurisdiction', 'Jurisdiction', 'IN', 'select', ['IN','GB','SG','DE','US'])}${field('registrationId', 'Registration identifier', 'U74999IN2026PLC123456')}${field('credentialType', 'Credential type', 'Enterprise Registration', 'select', ['Enterprise Registration','Company Status','Trade Licence','VAT Registration','Authorised Representative'])}${field('subjectDid', 'Subject DID', 'did:web:sandbox.entitylocker.io:entities:aster-foundry','text',null,'full')}
    </div><div class="form-actions"><button class="btn" id="resetIssuer">Reset</button><button class="btn btn-primary" id="issueCredentialSecondary">${icon('badge-check')} Issue credential</button></div></div>
    <div class="preview-card"><span class="eyebrow">Live credential preview</span><div class="credential-preview"><div class="preview-brand"><span>${icon('shield-check')}</span><strong>EntityLocker Registry</strong></div><div class="preview-value"><small>Credential type</small><h3 id="previewType">Enterprise Registration</h3><div class="preview-meta"><span id="previewEntity">Aster Foundry Ltd.</span><span>VALID</span></div></div></div></div></div>`;
  refreshIcons();
  const submit = () => issueCredential();
  document.querySelector('#issueCredential').addEventListener('click', submit);
  document.querySelector('#issueCredentialSecondary').addEventListener('click', submit);
  document.querySelector('#resetIssuer').addEventListener('click', () => renderIssuer());
  document.querySelector('[name="entityName"]').addEventListener('input', (event) => document.querySelector('#previewEntity').textContent = event.target.value);
  document.querySelector('[name="credentialType"]').addEventListener('change', (event) => document.querySelector('#previewType').textContent = event.target.value);
}

function field(name, label, value, type = 'text', options = null, full = '') {
  const input = type === 'select' ? `<select name="${name}">${options.map((option) => `<option>${escapeHtml(option)}</option>`).join('')}</select>` : `<input name="${name}" value="${escapeHtml(value)}">`;
  return `<div class="field ${full}"><label>${label}</label>${input}</div>`;
}

async function issueCredential() {
  const values = Object.fromEntries([...document.querySelectorAll('.form-panel [name]')].map((item) => [item.name, item.value]));
  try {
    const credential = await api('/api/credentials/issue', { method: 'POST', body: JSON.stringify({ entityName: values.entityName, jurisdiction: values.jurisdiction, registrationId: values.registrationId, type: values.credentialType, subjectDid: values.subjectDid }) });
    toast('Credential issued', `${credential.type} is ready in the wallet`);
  } catch (error) { toast('Issuance failed', String(error.message)); }
}

async function renderWallet() {
  const credentials = await api('/api/credentials');
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Enterprise wallet</span><h1>Credential inventory</h1></div><div class="header-actions"><button class="btn" id="walletFilter">${icon('sliders-horizontal')}<span>Filter</span></button><button class="btn btn-primary" data-action="issue">${icon('plus')}<span>Receive credential</span></button></div></div><div class="panel"><div class="panel-header"><h2>Stored credentials <span style="color:#879087">${credentials.length}</span></h2><button class="text-button">Export</button></div><div class="table-wrap">${credentialTable(credentials)}</div></div>`;
  refreshIcons();
  bindCommonActions();
}

function credentialTable(credentials) {
  if (!credentials.length) return `<div class="empty-state"><div>${icon('wallet-cards')}<strong>Your wallet is empty</strong><small>Issue a credential in the sandbox to add it here.</small></div></div>`;
  return `<table class="table"><thead><tr><th>Credential</th><th>Subject</th><th>Format</th><th>Issued</th><th>Status</th><th></th></tr></thead><tbody>${credentials.map((item) => `<tr><td><strong>${escapeHtml(item.type)}</strong><br><small>${escapeHtml(item.registrationId)}</small></td><td>${escapeHtml(shortDid(item.subjectDid))}</td><td>${escapeHtml(item.format)}</td><td>${timeAgo(item.issuedAt)}</td><td><span class="status-pill ${item.status === 'revoked' ? 'revoked' : ''}">${escapeHtml(item.status)}</span></td><td><div class="table-actions"><button class="icon-button credential-action" data-id="${item.id}" title="Credential actions">${icon('ellipsis')}</button></div></td></tr>`).join('')}</tbody></table>`;
}

async function renderVerifier() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">OpenID4VP verifier</span><h1>Presentation verifier</h1></div><div class="header-actions"><button class="btn" id="loadPresentation">${icon('scan-line')}<span>Load presentation</span></button><button class="btn btn-primary" id="runVerification">${icon('shield-check')}<span>Verify presentation</span></button></div></div><div class="verify-layout"><div class="panel"><div class="panel-header"><h2>Verification trace</h2><span class="status-pill pending" id="traceStatus">Ready</span></div><div class="trace-list" id="traceList">${verificationTrace(false)}</div></div><div class="panel"><div class="panel-header"><h2>VP token</h2><button class="text-button" id="copyToken">Copy</button></div><div class="token-box" id="tokenBox">{\n  "@context": ["https://www.w3.org/ns/credentials/v2"],\n  "type": ["VerifiablePresentation"],\n  "aud": "did:web:sandbox.entitylocker.io:verifiers:acme-bank",\n  "holder": "did:web:sandbox.entitylocker.io:entities:aster-foundry",\n  "nonce": "sandbox-nonce-7f82"\n}</div></div></div>`;
  refreshIcons();
  document.querySelector('#runVerification').addEventListener('click', runVerification);
  document.querySelector('#loadPresentation').addEventListener('click', () => toast('Presentation loaded', 'Sandbox enterprise credential attached'));
  document.querySelector('#copyToken').addEventListener('click', () => navigator.clipboard?.writeText(document.querySelector('#tokenBox').textContent).then(() => toast('Copied', 'VP token copied to clipboard')));
}

function verificationTrace(ran) {
  const steps = ['Sandbox request context','IETF SD-JWT VC claims','Canonical DID resolution','EdDSA issuer signature','Credential validity window','Bitstring status entry','SD-JWT holder binding','Sandbox trust policy','Immutable audit snapshot'];
  return steps.map((name, index) => `<div class="trace-step"><span class="trace-number">${index + 1}</span><div><strong>${name}</strong><br><small>${ran ? 'Validated in sandbox' : 'Awaiting presentation'}</small></div>${ran ? `<span class="trace-pass">${icon('circle-check')}</span>` : ''}</div>`).join('');
}

async function runVerification() {
  const credentials = await api('/api/credentials');
  if (!credentials.length) { toast('No credential found', 'Issue a credential before verification'); return; }
  const verification = await api('/api/verifications', { method: 'POST', body: JSON.stringify({ credentialId: credentials[0].id }) });
  document.querySelector('#traceList').innerHTML = verification.checks.map((step, index) => `<div class="trace-step"><span class="trace-number">${index + 1}</span><div><strong>${step.name}</strong><br><small>${step.status === 'passed' ? 'Validated in sandbox' : 'Check rejected'}</small></div><span class="trace-pass">${icon(step.status === 'passed' ? 'circle-check' : 'circle-x')}</span></div>`).join('');
  document.querySelector('#traceStatus').textContent = verification.valid ? 'Verified' : 'Rejected';
  document.querySelector('#traceStatus').className = `status-pill ${verification.valid ? '' : 'failed'}`;
  toast(verification.valid ? 'Presentation verified' : 'Presentation rejected', `Verification ${verification.id.slice(0,8)}`);
  refreshIcons();
}

async function renderDelegation() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Digital signing authority</span><h1>Representative delegation</h1></div><button class="btn btn-primary" id="newDelegation">${icon('user-plus')}<span>New delegation</span></button></div><div class="workspace-grid"><div class="panel"><div class="panel-header"><h2>Active delegations</h2><span class="status-pill">Sandbox</span></div><div id="delegationList" class="activity-list"></div></div><div class="panel form-panel"><h2 style="margin:0 0 14px;font-size:14px">Policy preview</h2><div class="form-grid"><div class="field"><label>Representative DID</label><input value="did:key:z6MkhSandboxRepresentative"></div><div class="field"><label>Scope</label><select><option>Issue and present credentials</option><option>Present credentials</option><option>Issue credentials</option></select></div><div class="field"><label>TTL</label><select><option value="900">15 minutes</option><option value="1800">30 minutes</option><option value="3600">60 minutes</option></select></div></div></div></div>`;
  refreshIcons();
  document.querySelector('#newDelegation').addEventListener('click', createDelegation);
  await loadDelegations();
}

async function createDelegation() {
  const delegation = await api('/api/delegations', { method: 'POST', body: JSON.stringify({ representative: 'did:key:z6MkhSandboxRepresentative', scope: 'Issue and present credentials', expiresIn: 900 }) });
  toast('Delegation created', `Expires in ${delegation.expiresIn / 60} minutes`);
  await loadDelegations();
}
async function loadDelegations() {
  const overview = await api('/api/overview');
  const activity = overview.activity.filter((item) => item.type === 'delegation');
  document.querySelector('#delegationList').innerHTML = activity.length ? activity.map((item) => `<div class="activity-row"><span class="activity-icon">${icon('user-round-check')}</span><div><strong>${escapeHtml(item.title)}</strong><small>${escapeHtml(item.detail)}</small></div><span class="status-pill">active</span></div>`).join('') : `<div class="empty-state"><div>${icon('users-round')}<strong>No active delegations</strong><small>Create a time-bounded representative authority.</small></div></div>`;
  refreshIcons();
}

async function renderStatus() {
  const credentials = await api('/api/credentials');
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Status & revocation</span><h1>Credential status</h1></div><button class="btn btn-danger" id="revokeStatus">${icon('ban')}<span>Revoke credential</span></button></div><div class="panel"><div class="panel-header"><h2>Sharded status list</h2><span class="status-pill">131072 bits</span></div><div class="table-wrap">${credentialTable(credentials)}</div></div>`;
  refreshIcons();
  bindCommonActions();
  document.querySelector('#revokeStatus').addEventListener('click', async () => {
    if (!credentials.length) { toast('No credential found', 'Issue a credential first'); return; }
    await api('/api/status/revoke', { method: 'POST', body: JSON.stringify({ credentialId: credentials[0].id }) });
    toast('Credential revoked', 'Bitstring status entry set');
    renderStatus();
  });
}

async function renderKeys() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Crypto-agile key management</span><h1>Managed keys</h1></div><button class="btn btn-primary" id="generateKey">${icon('key-round')}<span>Generate key</span></button></div><div class="panel"><div class="panel-header"><h2>Keys</h2><button class="text-button">Rotation policy</button></div><div id="keyGrid" class="key-grid" style="padding:12px"></div></div>`;
  refreshIcons();
  document.querySelector('#generateKey').addEventListener('click', async () => {
    await api('/api/keys', { method: 'POST', body: JSON.stringify({ suite: 'Hybrid Ed25519 + ML-DSA-65', role: 'Assertion method' }) });
    toast('Key generated', 'New active signing key');
    renderKeys();
  });
  const overview = await api('/api/overview');
  const data = await fetch('/api/overview').then((response) => response.json());
  document.querySelector('#keyGrid').innerHTML = `<div class="key-card"><div class="key-card-head"><span class="protocol-icon">${icon('fingerprint')}</span><span class="status-pill">active</span></div><h3>Ed25519 assertion key</h3><p>did:web:sandbox.entitylocker.io:entities:aster-foundry#assertion-ed25519</p><small>Retains classical verification compatibility</small></div><div class="key-card"><div class="key-card-head"><span class="protocol-icon">${icon('shield-check')}</span><span class="status-pill">active</span></div><h3>ML-DSA-65 composite</h3><p>did:web:sandbox.entitylocker.io:entities:aster-foundry#composite-mldsa65</p><small>FIPS 204 hybrid signing profile</small></div><div class="key-card"><div class="key-card-head"><span class="protocol-icon">${icon('lock-keyhole')}</span><span class="status-pill">active</span></div><h3>Key agreement</h3><p>did:web:sandbox.entitylocker.io:entities:aster-foundry#agreement-x25519</p><small>AES-256-GCM envelope protection</small></div>`;
  refreshIcons();
}

async function renderVault() {
  content.innerHTML = `<div class="page-header"><div><span class="eyebrow">Segregated certificate vault</span><h1>Quorum ceremonies</h1></div><button class="btn btn-primary" id="newCeremony">${icon('stamp')}<span>New ceremony</span></button></div><div class="dashboard-grid"><div class="panel"><div class="panel-header"><h2>Recent ceremonies</h2><span class="status-pill">Two-custodian</span></div><div id="ceremonyList" class="activity-list"><div class="empty-state"><div>${icon('vault')}<strong>No ceremonies</strong><small>Create a protected vault operation.</small></div></div></div></div><div class="panel"><div class="panel-header"><h2>Vault boundaries</h2></div><div class="protocol-list"><div class="protocol-row"><span class="protocol-icon">${icon('shield-off')}</span><div><strong>Wallet roles blocked</strong><small>Holder and representative roles isolated</small></div><span class="status-pill">Enforced</span></div><div class="protocol-row"><span class="protocol-icon">${icon('fingerprint')}</span><div><strong>HSM boundary</strong><small>Private key export disabled</small></div><span class="status-pill">Active</span></div></div></div></div>`;
  refreshIcons();
  document.querySelector('#newCeremony').addEventListener('click', async () => {
    const ceremony = await api('/api/ceremonies', { method: 'POST', body: JSON.stringify({ operation: 'Rotate signing key', target: 'DID assertion key' }) });
    document.querySelector('#ceremonyList').innerHTML = `<div class="activity-row"><span class="activity-icon">${icon('stamp')}</span><div><strong>${escapeHtml(ceremony.operation)}</strong><small>Approvals: ${ceremony.approvals.join(' + ')}</small></div><span class="status-pill">approved</span></div>`;
    toast('Quorum approved', 'Both custodians approved the ceremony');
    refreshIcons();
  });
}

function bindCommonActions() {
  document.querySelectorAll('[data-action="issue"]').forEach((button) => button.addEventListener('click', () => renderIssuer()));
}

async function renderView(name) {
  if (name === 'v1') return renderV1Compatibility();
  if (name === 'overview') return renderOverview();
  if (name === 'issuer') return renderIssuer();
  if (name === 'wallet') return renderWallet();
  if (name === 'verifier') return renderVerifier();
  if (name === 'delegation') return renderDelegation();
  if (name === 'status') return renderStatus();
  if (name === 'keys') return renderKeys();
  if (name === 'vault') return renderVault();
  if (name === 'activity') return renderOverview();
}

renderView(location.hash.slice(1) || 'overview');
refreshIcons();
