/**
 * Post-quantum cryptography algorithms supported by PQMagic
 */

// Common types
export interface KeyPair {
  publicKey: Buffer;
  secretKey: Buffer;
}

export interface EncapsulationResult {
  ciphertext: Buffer;
  sharedSecret: Buffer;
}

export interface AlgorithmDetails {
  algorithm: string;
  version?: string;
  publicKeyLength: number;
  secretKeyLength: number;
  claimedNistLevel: number;
}

export interface KemAlgorithmDetails extends AlgorithmDetails {
  ciphertextLength: number;
  sharedSecretLength: number;
  isIndCca: boolean;
}

export interface SigAlgorithmDetails extends AlgorithmDetails {
  signatureLength: number;
  isEufCma: boolean;
  isSufCma: boolean;
  supportsContextString: boolean;
}

// Context string support for certain signature algorithms
export interface SignatureWithContext {
  signature: Buffer;
  keyPair: KeyPair;
}

// KEM algorithms supported by PQMagic
export type KemAlgorithm =
  // NIST standardized algorithms
  | 'ML-KEM-512'
  | 'ML-KEM-768'
  | 'ML-KEM-1024'
  // Kyber (pre-standardization)
  | 'Kyber512'
  | 'Kyber768'
  | 'Kyber1024'
  // Proprietary high-performance algorithms
  | 'Aigis-Enc-1'
  | 'Aigis-Enc-2'
  | 'Aigis-Enc-3'
  | 'Aigis-Enc-4'
  | string; // Allow other algorithms not explicitly listed

// Signature algorithms supported by PQMagic
export type SigAlgorithm =
  // NIST standardized algorithms - ML-DSA (with context support)
  | 'ML-DSA-44'
  | 'ML-DSA-65'
  | 'ML-DSA-87'
  // Dilithium (pre-standardization)
  | 'Dilithium2'
  | 'Dilithium3'
  | 'Dilithium5'
  // SLH-DSA (SPHINCS+) - SHA2 variants
  | 'SLH-DSA-SHA2-128f'
  | 'SLH-DSA-SHA2-128s'
  | 'SLH-DSA-SHA2-192f'
  | 'SLH-DSA-SHA2-192s'
  | 'SLH-DSA-SHA2-256f'
  | 'SLH-DSA-SHA2-256s'
  // SLH-DSA (SPHINCS+) - SHAKE variants
  | 'SLH-DSA-SHAKE-128f'
  | 'SLH-DSA-SHAKE-128s'
  | 'SLH-DSA-SHAKE-192f'
  | 'SLH-DSA-SHAKE-192s'
  | 'SLH-DSA-SHAKE-256f'
  | 'SLH-DSA-SHAKE-256s'
  // SLH-DSA (SPHINCS+) - SM3 variants
  | 'SLH-DSA-SM3-128f'
  | 'SLH-DSA-SM3-128s'
  // SPHINCS-Alpha (enhanced performance) - SHA2 variants
  | 'SPHINCS-A-SHA2-128f'
  | 'SPHINCS-A-SHA2-128s'
  | 'SPHINCS-A-SHA2-192f'
  | 'SPHINCS-A-SHA2-192s'
  | 'SPHINCS-A-SHA2-256f'
  | 'SPHINCS-A-SHA2-256s'
  // SPHINCS-Alpha - SHAKE variants
  | 'SPHINCS-A-SHAKE-128f'
  | 'SPHINCS-A-SHAKE-128s'
  | 'SPHINCS-A-SHAKE-192f'
  | 'SPHINCS-A-SHAKE-192s'
  | 'SPHINCS-A-SHAKE-256f'
  | 'SPHINCS-A-SHAKE-256s'
  // SPHINCS-Alpha - SM3 variants
  | 'SPHINCS-A-SM3-128f'
  | 'SPHINCS-A-SM3-128s'
  // Proprietary high-performance algorithms (with context support)
  | 'Aigis-Sig-1'
  | 'Aigis-Sig-2'
  | 'Aigis-Sig-3'
  | string; // Allow other algorithms not explicitly listed

// Security levels - NIST post-quantum cryptography levels
export enum NistLevel {
  Level1 = 1, // AES-128 equivalent
  Level2 = 2, // Between Level 1 and 3
  Level3 = 3, // AES-192 equivalent
  Level4 = 4, // Between Level 3 and 5
  Level5 = 5, // AES-256 equivalent
}

// Error types
export class PQMagicError extends Error {
  constructor(
    message: string,
    public readonly algorithm?: string
  ) {
    super(message);
    this.name = 'PQMagicError';
  }
}

export class AlgorithmNotSupportedError extends PQMagicError {
  constructor(algorithm: string) {
    super(`Algorithm '${algorithm}' is not supported or not enabled`, algorithm);
    this.name = 'AlgorithmNotSupportedError';
  }
}

export class InvalidKeyLengthError extends PQMagicError {
  constructor(expected: number, actual: number) {
    super(`Invalid key length: expected ${expected}, got ${actual}`);
    this.name = 'InvalidKeyLengthError';
  }
}

export class CryptographicOperationError extends PQMagicError {
  constructor(operation: string, algorithm?: string) {
    super(`${operation} failed${algorithm ? ` for algorithm ${algorithm}` : ''}`, algorithm);
    this.name = 'CryptographicOperationError';
  }
}

export class ContextStringNotSupportedError extends PQMagicError {
  constructor(algorithm: string) {
    super(`Algorithm '${algorithm}' does not support context strings`, algorithm);
    this.name = 'ContextStringNotSupportedError';
  }
}

// Configuration options
export interface PQMagicOptions {
  /**
   * Enable/disable automatic algorithm validation
   * @default true
   */
  validateAlgorithms?: boolean;

  /**
   * Enable/disable secure memory clearing
   * @default true
   */
  secureMemory?: boolean;

  /**
   * Enable context string validation for supported algorithms
   * @default true
   */
  validateContextStrings?: boolean;
}

// System information
export interface SystemInfo {
  version: {
    package: string;
    pqmagic: string;
    wrapper: string;
  };
  platform: {
    os: string;
    arch: string;
    node: string;
  };
  algorithms: {
    kems: string[];
    signatures: string[];
  };
}

// Benchmark results
export interface BenchmarkResult {
  operationsPerSecond: number;
  averageTimeMs: number;
  minTimeMs: number;
  maxTimeMs: number;
  standardDeviation: number;
  iterations: number;
}