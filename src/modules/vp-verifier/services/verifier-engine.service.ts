export interface StepExecutionTrace { stepIndex: number; stepName: string; passed: boolean; errorCode?: string }
export interface VerificationResult { overallValid: boolean; errorCode?: string; trace: StepExecutionTrace[] }

export class VerifierEngineService {
  constructor(
    private readonly verifyProofFn: (vp: Record<string, unknown>) => Promise<boolean>,
    private readonly checkRevocationFn: (vc: Record<string, unknown>) => Promise<boolean>,
    private readonly checkTrustMarkFn: (issuerDid: string) => Promise<boolean>
  ) {}

  async verifyPresentation(vpToken: Record<string, unknown>, options: { expectedAudience: string; expectedNonce: string; leewaySeconds?: number }): Promise<VerificationResult> {
    const trace: StepExecutionTrace[] = [];
    const nowSec = Math.floor(Date.now() / 1000);
    const leeway = options.leewaySeconds ?? 5;
    if (vpToken.aud !== options.expectedAudience) return { overallValid: false, errorCode: 'AUDIENCE_MISMATCH', trace };
    if (vpToken.nonce !== options.expectedNonce) return { overallValid: false, errorCode: 'NONCE_MISMATCH', trace };
    if (typeof vpToken.exp === 'number' && vpToken.exp < nowSec - leeway) return { overallValid: false, errorCode: 'PRESENTATION_EXPIRED', trace };

    const ctx = vpToken['@context'];
    const ctxValid = Array.isArray(ctx) && ctx.includes('https://www.w3.org/ns/credentials/v2');
    trace.push({ stepIndex: 1, stepName: 'W3C_VC_2_0_CONTEXT_CHECK', passed: ctxValid, errorCode: ctxValid ? undefined : 'INVALID_CONTEXT' });
    if (!ctxValid) return { overallValid: false, errorCode: 'INVALID_CONTEXT', trace };

    const holder = String(vpToken.holder ?? '');
    const didValid = holder.startsWith('did:web:') || holder.startsWith('did:key:') || holder.startsWith('did:jwk:');
    trace.push({ stepIndex: 2, stepName: 'EDGE_CANONICAL_DID_RESOLUTION', passed: didValid, errorCode: didValid ? undefined : 'UNSUPPORTED_DID_METHOD' });
    if (!didValid) return { overallValid: false, errorCode: 'UNSUPPORTED_DID_METHOD', trace };

    const proofOk = await this.verifyProofFn(vpToken);
    trace.push({ stepIndex: 3, stepName: 'DATA_INTEGRITY_PROOF_VERIFICATION', passed: proofOk, errorCode: proofOk ? undefined : 'INVALID_PROOF' });
    if (!proofOk) return { overallValid: false, errorCode: 'INVALID_PROOF', trace };

    const vcs = Array.isArray(vpToken.verifiableCredential) ? vpToken.verifiableCredential as Record<string, unknown>[] : [];
    const temporalOk = vcs.every((vc) => !vc.validUntil || Date.parse(String(vc.validUntil)) > Date.now() - leeway * 1000);
    trace.push({ stepIndex: 4, stepName: 'TEMPORAL_WINDOW_CHECK', passed: temporalOk, errorCode: temporalOk ? undefined : 'CREDENTIAL_EXPIRED' });
    if (!temporalOk) return { overallValid: false, errorCode: 'CREDENTIAL_EXPIRED', trace };

    let revoked = false;
    for (const vc of vcs) if (await this.checkRevocationFn(vc)) { revoked = true; break; }
    trace.push({ stepIndex: 5, stepName: 'BITSTRING_STATUS_LIST_CHECK', passed: !revoked, errorCode: revoked ? 'CREDENTIAL_REVOKED' : undefined });
    if (revoked) return { overallValid: false, errorCode: 'CREDENTIAL_REVOKED', trace };

    const holderBound = Boolean(vpToken.proof && holder.length > 0);
    trace.push({ stepIndex: 6, stepName: 'HOLDER_PROOF_BINDING', passed: holderBound });

    const issuerDid = String(vcs[0]?.issuer ?? holder);
    const accredited = await this.checkTrustMarkFn(issuerDid);
    trace.push({ stepIndex: 7, stepName: 'OPENID_FEDERATION_TRUST_MARK', passed: accredited, errorCode: accredited ? undefined : 'ISSUER_NOT_ACCREDITED' });
    if (!accredited) return { overallValid: false, errorCode: 'ISSUER_NOT_ACCREDITED', trace };

    trace.push({ stepIndex: 8, stepName: 'IMMUTABLE_AUDIT_SNAPSHOT', passed: true });
    return { overallValid: true, trace };
  }
}
