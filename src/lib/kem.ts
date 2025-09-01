/**
 * Key Encapsulation Mechanism (KEM) implementation
 */

import { promisify } from 'util';
import {
  KeyPair,
  EncapsulationResult,
  KemAlgorithm,
  KemAlgorithmDetails,
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
} from '../types';

export {
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
};

// Import native bindings
// eslint-disable-next-line @typescript-eslint/no-var-requires
const native = require('../../build/Release/pqmagic_node.node');

export class KEM {
  private readonly nativeKem: unknown;
  private readonly algorithmName: string;

  constructor(algorithm: KemAlgorithm) {
    this.algorithmName = algorithm;
    
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call
      this.nativeKem = new native.KEM(algorithm);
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
  getAlgorithmDetails(): KemAlgorithmDetails {
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeKem as any).getAlgorithmDetails() as KemAlgorithmDetails;
    } catch (error) {
      throw new CryptographicOperationError('Failed to get algorithm details', this.algorithmName);
    }
  }

  /**
   * Generate a keypair synchronously
   */
  generateKeypairSync(): KeyPair {
    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeKem as any).generateKeypairSync() as KeyPair;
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
      return await (this.nativeKem as any).generateKeypair() as Promise<KeyPair>;
    } catch (error) {
      throw new CryptographicOperationError('Key generation failed', this.algorithmName);
    }
  }

  /**
   * Encapsulate a shared secret synchronously
   */
  encapsulateSync(publicKey: Buffer): EncapsulationResult {
    if (!Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0); // Will be updated with proper validation
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeKem as any).encapsulateSync(publicKey) as EncapsulationResult;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Encapsulation failed', this.algorithmName);
    }
  }

  /**
   * Encapsulate a shared secret asynchronously
   */
  async encapsulate(publicKey: Buffer): Promise<EncapsulationResult> {
    if (!Buffer.isBuffer(publicKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeKem as any).encapsulate(publicKey) as Promise<EncapsulationResult>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Invalid public key length')) {
        const details = this.getAlgorithmDetails();
        throw new InvalidKeyLengthError(details.publicKeyLength, publicKey.length);
      }
      throw new CryptographicOperationError('Encapsulation failed', this.algorithmName);
    }
  }

  /**
   * Decapsulate a shared secret synchronously
   */
  decapsulateSync(ciphertext: Buffer, secretKey: Buffer): Buffer {
    if (!Buffer.isBuffer(ciphertext) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return (this.nativeKem as any).decapsulateSync(ciphertext, secretKey) as Buffer;
    } catch (error) {
      if (error instanceof Error && error.message.includes('length')) {
        const details = this.getAlgorithmDetails();
        if (error.message.includes('ciphertext')) {
          throw new InvalidKeyLengthError(details.ciphertextLength, ciphertext.length);
        } else if (error.message.includes('secret key')) {
          throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
        }
      }
      throw new CryptographicOperationError('Decapsulation failed', this.algorithmName);
    }
  }

  /**
   * Decapsulate a shared secret asynchronously
   */
  async decapsulate(ciphertext: Buffer, secretKey: Buffer): Promise<Buffer> {
    if (!Buffer.isBuffer(ciphertext) || !Buffer.isBuffer(secretKey)) {
      throw new InvalidKeyLengthError(0, 0);
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access
      return await (this.nativeKem as any).decapsulate(ciphertext, secretKey) as Promise<Buffer>;
    } catch (error) {
      if (error instanceof Error && error.message.includes('length')) {
        const details = this.getAlgorithmDetails();
        if (error.message.includes('ciphertext')) {
          throw new InvalidKeyLengthError(details.ciphertextLength, ciphertext.length);
        } else if (error.message.includes('secret key')) {
          throw new InvalidKeyLengthError(details.secretKeyLength, secretKey.length);
        }
      }
      throw new CryptographicOperationError('Decapsulation failed', this.algorithmName);
    }
  }
}

/**
 * Get list of enabled KEM algorithms
 */
export function getEnabledKems(): string[] {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.getEnabledKems() as string[];
  } catch (error) {
    return [];
  }
}

/**
 * Check if a KEM algorithm is supported
 */
export function isKemSupported(algorithm: string): boolean {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.isKemSupported(algorithm) as boolean;
  } catch (error) {
    return false;
  }
}

/**
 * Get detailed information about a KEM algorithm
 */
export function getKemDetails(algorithm: string): KemAlgorithmDetails {
  if (!isKemSupported(algorithm)) {
    throw new AlgorithmNotSupportedError(algorithm);
  }

  try {
    const kem = new KEM(algorithm);
    return kem.getAlgorithmDetails();
  } catch (error) {
    throw new AlgorithmNotSupportedError(algorithm);
  }
}