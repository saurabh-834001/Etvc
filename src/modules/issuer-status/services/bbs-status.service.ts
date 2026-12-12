import {
  generateBls12381G2KeyPair,
  blsSign,
  blsVerify,
  blsCreateProof,
  blsVerifyProof,
} from '@mattrglobal/bbs-signatures';

export interface BbsStatusCredential {
  messages: Uint8Array[];
  signature: Uint8Array;
  publicKey: Uint8Array;
}

export class BbsStatusService {
  async issue(messages: string[]): Promise<BbsStatusCredential> {
    if (!messages.length) throw new Error('BBS_MESSAGES_REQUIRED');
    const keyPair = await generateBls12381G2KeyPair();
    const encodedMessages = messages.map((message) => new TextEncoder().encode(message));
    const signature = await blsSign({
      keyPair,
      messages: encodedMessages,
    });
    return { messages: encodedMessages, signature, publicKey: keyPair.publicKey };
  }

  async verify(credential: BbsStatusCredential): Promise<boolean> {
    const result = await blsVerify({
      publicKey: credential.publicKey,
      messages: credential.messages,
      signature: credential.signature,
    });
    return result.verified;
  }

  async disclose(credential: BbsStatusCredential, disclosedIndexes: number[], nonce: string): Promise<Uint8Array> {
    if (disclosedIndexes.some((index) => index < 0 || index >= credential.messages.length)) throw new Error('INVALID_BBS_DISCLOSURE_INDEX');
    return blsCreateProof({
      publicKey: credential.publicKey,
      messages: credential.messages,
      signature: credential.signature,
      nonce: new TextEncoder().encode(nonce),
      revealed: disclosedIndexes,
    });
  }

  async verifyDisclosure(credential: BbsStatusCredential, proof: Uint8Array, disclosedIndexes: number[], nonce: string): Promise<boolean> {
    const revealedMessages = disclosedIndexes.map((index) => credential.messages[index]).filter(Boolean);
    const result = await blsVerifyProof({
      publicKey: credential.publicKey,
      proof,
      messages: revealedMessages,
      nonce: new TextEncoder().encode(nonce),
    });
    return result.verified;
  }
}
