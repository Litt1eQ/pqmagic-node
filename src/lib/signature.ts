/**
 * Digital Signature implementation
 */

import { promisify } from 'util';
import {
  KeyPair,
  SigAlgorithm,
  SigAlgorithmDetails,
  SignatureWithContext,
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
  ContextStringNotSupportedError,
} from '../types';

export {
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
  ContextStringNotSupportedError,
};

// Import native bindings
// eslint-disable-next-line @typescript-eslint/no-var-requires
const native = require('../../build/Release/pqmagic_node.node');

export class Signature {
  private readonly nativeSignature: unknown;
  private readonly algorithmName: string;

  constructor(algorithm: SigAlgorithm) {
    this.algorithmName = algorithm;
    
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call
      this.nativeSignature = new native.Signature(algorithm);
    } catch (error) {
      throw new AlgorithmNotSupportedError(algorithm);
    }
  }

  /**
   * Get the algorithm name
   */
  getAlgorithmName(): string {
    return this.algorithmName;
  }

  /**
   * Get detailed algorithm information
   */
  getAlgorithmDetails(): SigAlgorithmDetails {
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).getAlgorithmDetails() as SigAlgorithmDetails;
    } catch (error) {
      throw new CryptographicOperationError('Failed to get algorithm details', this.algorithmName);
    }
  }

  /**
   * Check if the algorithm supports context strings
   */
  supportsContextStrings(): boolean {
    const details = this.getAlgorithmDetails();
    return details.supportsContextString;
  }

  /**
   * Generate a keypair synchronously
   */
  generateKeypairSync(): KeyPair {
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).generateKeypairSync() as KeyPair;
    } catch (error) {
      throw new CryptographicOperationError('Key generation failed', this.algorithmName);
    }
  }

  /**
   * Generate a keypair asynchronously
   */
  async generateKeypair(): Promise<KeyPair> {
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).generateKeypair() as Promise<KeyPair>;
    } catch (error) {
      throw new CryptographicOperationError('Key generation failed', this.algorithmName);
    }
  }

  /**
   * Sign a message synchronously
   */
  signSync(message: Buffer, secretKey: Buffer): Buffer {
    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).signSync(message, secretKey) as Buffer;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid secret key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
      }
      throw new CryptographicOperationError('Signing failed', this.algorithmName);
    }
  }

  /**
   * Sign a message asynchronously
   */
  async sign(message: Buffer, secretKey: Buffer): Promise<Buffer> {
    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).sign(message, secretKey) as Promise<Buffer>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid secret key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
      }
      throw new CryptographicOperationError('Signing failed', this.algorithmName);
    }
  }

  /**
   * Verify a signature synchronously
   */
  verifySync(message: Buffer, signature: Buffer, publicKey: Buffer): boolean {
    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(signature) || !Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).verifySync(message, signature, publicKey) as boolean;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Verification failed', this.algorithmName);
    }
  }

  /**
   * Verify a signature asynchronously
   */
  async verify(message: Buffer, signature: Buffer, publicKey: Buffer): Promise<boolean> {
    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(signature) || !Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).verify(message, signature, publicKey) as Promise<boolean>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Verification failed', this.algorithmName);
    }
  }

  /**
   * Sign a message with context string synchronously (for supported algorithms)
   */
  signWithContextSync(message: Buffer, context: Buffer, secretKey: Buffer): Buffer {
    if (!this.supportsContextStrings()) {
      throw new ContextStringNotSupportedError(this.algorithmName);
    }

    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(context) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).signWithContextSync(message, context, secretKey) as Buffer;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid secret key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
      }
      throw new CryptographicOperationError('Signing with context failed', this.algorithmName);
    }
  }

  /**
   * Sign a message with context string asynchronously (for supported algorithms)
   */
  async signWithContext(message: Buffer, context: Buffer, secretKey: Buffer): Promise<Buffer> {
    if (!this.supportsContextStrings()) {
      throw new ContextStringNotSupportedError(this.algorithmName);
    }

    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(context) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).signWithContext(message, context, secretKey) as Promise<Buffer>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid secret key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
      }
      throw new CryptographicOperationError('Signing with context failed', this.algorithmName);
    }
  }

  /**
   * Verify a signature with context string synchronously (for supported algorithms)
   */
  verifyWithContextSync(message: Buffer, signature: Buffer, context: Buffer, publicKey: Buffer): boolean {
    if (!this.supportsContextStrings()) {
      throw new ContextStringNotSupportedError(this.algorithmName);
    }

    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(signature) || 
        !Buffer.isBuffer(context) || !Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).verifyWithContextSync(message, signature, context, publicKey) as boolean;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Verification with context failed', this.algorithmName);
    }
  }

  /**
   * Verify a signature with context string asynchronously (for supported algorithms)
   */
  async verifyWithContext(message: Buffer, signature: Buffer, context: Buffer, publicKey: Buffer): Promise<boolean> {
    if (!this.supportsContextStrings()) {
      throw new ContextStringNotSupportedError(this.algorithmName);
    }

    if (!Buffer.isBuffer(message) || !Buffer.isBuffer(signature) || 
        !Buffer.isBuffer(context) || !Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).verifyWithContext(message, signature, context, publicKey) as Promise<boolean>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Verification with context failed', this.algorithmName);
    }
  }

  /**
   * Sign a message with a new keypair synchronously
   */
  signWithNewKeySync(message: Buffer): SignatureWithContext {
    if (!Buffer.isBuffer(message)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeSignature as any).signWithNewKeySync(message) as SignatureWithContext;
    } catch (error) {
      throw new CryptographicOperationError('Signing with new key failed', this.algorithmName);
    }
  }

  /**
   * Sign a message with a new keypair asynchronously
   */
  async signWithNewKey(message: Buffer): Promise<SignatureWithContext> {
    if (!Buffer.isBuffer(message)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeSignature as any).signWithNewKey(message) as Promise<SignatureWithContext>;
    } catch (error) {
      throw new CryptographicOperationError('Signing with new key failed', this.algorithmName);
    }
  }

}

/**
 * Get list of enabled signature algorithms
 */
export function getEnabledSigs(): string[] {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.getEnabledSigs() as string[];
  } catch (error) {
    return [];
  }
}

/**
 * Check if a signature algorithm is supported
 */
export function isSigSupported(algorithm: string): boolean {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.isSigSupported(algorithm) as boolean;
  } catch (error) {
    return false;
  }
}

/**
 * Check if an algorithm supports context strings
 */
export function supportsContextString(algorithm: string): boolean {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.supportsContextString(algorithm) as boolean;
  } catch (error) {
    return false;
  }
}

/**
 * Get detailed information about a signature algorithm
 */
export function getSigDetails(algorithm: string): SigAlgorithmDetails {
  if (!isSigSupported(algorithm)) {
    throw new AlgorithmNotSupportedError(algorithm);
  }

  try {
    const sig = new Signature(algorithm);
    return sig.getAlgorithmDetails();
  } catch (error) {
    throw new AlgorithmNotSupportedError(algorithm);
  }
}