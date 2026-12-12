import { X509Certificate } from 'node:crypto';

export class CertificateChainService {
  verifyChain(chainPem: string[], trustAnchorPem: string): { valid: boolean; subject?: string; issuer?: string; errorCode?: string } {
    if (!chainPem.length || !trustAnchorPem) return { valid: false, errorCode: 'CERTIFICATE_CHAIN_OR_TRUST_ANCHOR_REQUIRED' };
    try {
      const trustAnchor = new X509Certificate(trustAnchorPem);
      let current = new X509Certificate(chainPem[0]);
      if (current.validToDate <= new Date() || current.validFromDate > new Date()) return { valid: false, errorCode: 'CERTIFICATE_OUTSIDE_VALIDITY_WINDOW' };

      for (let index = 1; index < chainPem.length; index++) {
        const issuer = new X509Certificate(chainPem[index]);
        if (issuer.validToDate <= new Date() || issuer.validFromDate > new Date()) return { valid: false, errorCode: 'ISSUER_OUTSIDE_VALIDITY_WINDOW' };
        if (!issuer.checkIssued(current) || !current.verify(issuer.publicKey)) return { valid: false, errorCode: 'CERTIFICATE_SIGNATURE_OR_ISSUER_INVALID' };
        current = issuer;
      }

      if (!trustAnchor.checkIssued(current) || !current.verify(trustAnchor.publicKey)) return { valid: false, errorCode: 'TRUST_ANCHOR_MISMATCH' };
      return { valid: true, subject: new X509Certificate(chainPem[0]).subject, issuer: new X509Certificate(chainPem[0]).issuer };
    } catch {
      return { valid: false, errorCode: 'INVALID_CERTIFICATE_CHAIN' };
    }
  }
}
