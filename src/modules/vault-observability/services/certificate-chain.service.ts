import { X509Certificate } from 'node:crypto';

export class CertificateChainService {
  verifyChain(chainPem: string[], trustAnchorPem: string): { valid: boolean; subject?: string; issuer?: string; errorCode?: string } {
    if (!chainPem.length || !trustAnchorPem) return { valid: false, errorCode: 'CERTIFICATE_CHAIN_OR_TRUST_ANCHOR_REQUIRED' };
    try {
      const trustAnchor = new X509Certificate(trustAnchorPem);
      let current = new X509Certificate(chainPem[0]);
      if (current.validToDate <= new Date()) return { valid: false, errorCode: 'CERTIFICATE_EXPIRED' };

      for (let index = 1; index < chainPem.length; index++) {
        const issuer = new X509Certificate(chainPem[index]);
        if (!issuer.checkIssued(current)) return { valid: false, errorCode: 'CERTIFICATE_ISSUER_MISMATCH' };
        current = issuer;
      }

      if (!trustAnchor.checkIssued(current)) return { valid: false, errorCode: 'TRUST_ANCHOR_MISMATCH' };
      return { valid: true, subject: new X509Certificate(chainPem[0]).subject, issuer: new X509Certificate(chainPem[0]).issuer };
    } catch {
      return { valid: false, errorCode: 'INVALID_CERTIFICATE_CHAIN' };
    }
  }
}
