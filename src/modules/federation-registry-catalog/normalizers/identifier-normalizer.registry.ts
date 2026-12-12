export class EntityIdentifierNormalizerRegistry {
  private readonly didWebPattern = /^did:web:[a-z0-9.-]+(?::entities:[0-9a-f-]+)?$/i;

  normalize(rawIdentifier: string): string {
    const value = rawIdentifier.trim();
    if (!value) throw new Error('EMPTY_ENTITY_IDENTIFIER');
    if (value.startsWith('did:web:')) {
      if (!this.didWebPattern.test(value)) throw new Error('INVALID_DID_WEB_ENTITY_IDENTIFIER');
      return value.toLowerCase();
    }
    return value.toUpperCase().replace(/[\s-]/g, '');
  }
}
