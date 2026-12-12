export interface SigningPolicyEvaluation {
  status: 'PERMITTED' | 'REQUIRES_CO_SIGNATURE' | 'BLOCKED';
  code?: string;
}

export class DsaPolicyService {
  evaluateTransaction(params: { amount: number; authorizedLimit: number; coSignatureThreshold?: number }): SigningPolicyEvaluation {
    if (params.amount > params.authorizedLimit) return { status: 'BLOCKED', code: 'AUTHORISED_LIMIT_EXCEEDED' };
    if (params.coSignatureThreshold !== undefined && params.amount > params.coSignatureThreshold) {
      return { status: 'REQUIRES_CO_SIGNATURE', code: 'DUAL_APPROVAL_REQUIRED' };
    }
    return { status: 'PERMITTED' };
  }
}
