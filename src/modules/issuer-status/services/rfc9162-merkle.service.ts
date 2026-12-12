import { createHash } from 'node:crypto';

export interface MerkleProofStep { level: number; siblingHash: string; position: 'left' | 'right' }

export class Rfc9162MerkleService {
  private leafHash(data: string): Buffer {
    return createHash('sha256').update(Buffer.concat([Buffer.from([0x00]), Buffer.from(data)])).digest();
  }

  private nodeHash(left: Buffer, right: Buffer): Buffer {
    return createHash('sha256').update(Buffer.concat([Buffer.from([0x01]), left, right])).digest();
  }

  build(leaves: string[]): { root: string; levels: Buffer[][] } {
    if (!leaves.length) throw new Error('MERKLE_LEAF_SET_EMPTY');
    let level = leaves.map((leaf) => this.leafHash(leaf));
    const levels = [level];
    while (level.length > 1) {
      const next: Buffer[] = [];
      for (let index = 0; index < level.length; index += 2) {
        next.push(index + 1 < level.length ? this.nodeHash(level[index], level[index + 1]) : level[index]);
      }
      level = next;
      levels.push(level);
    }
    return { root: level[0].toString('hex'), levels };
  }

  inclusionProof(leaves: string[], targetIndex: number): MerkleProofStep[] {
    if (!Number.isInteger(targetIndex) || targetIndex < 0 || targetIndex >= leaves.length) throw new Error('INVALID_MERKLE_LEAF_INDEX');
    const { levels } = this.build(leaves);
    let index = targetIndex;
    const proof: MerkleProofStep[] = [];
    for (let levelIndex = 0; levelIndex < levels.length - 1; levelIndex++) {
      const level = levels[levelIndex];
      const siblingIndex = index % 2 === 0 ? index + 1 : index - 1;
      if (siblingIndex < level.length) {
        proof.push({
          level: levelIndex,
          siblingHash: level[siblingIndex].toString('hex'),
          position: index % 2 === 0 ? 'right' : 'left',
        });
      }
      index = Math.floor(index / 2);
    }
    return proof;
  }

  verifyInclusion(leaf: string, leafIndex: number, leafCount: number, proof: MerkleProofStep[], expectedRoot: string): boolean {
    if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafCount <= leafIndex) return false;
    let current = this.leafHash(leaf);
    let index = leafIndex;
    for (const step of proof) {
      if (step.position === 'left') current = this.nodeHash(Buffer.from(step.siblingHash, 'hex'), current);
      else current = this.nodeHash(current, Buffer.from(step.siblingHash, 'hex'));
      index = Math.floor(index / 2);
    }
    return current.toString('hex') === expectedRoot;
  }
}
