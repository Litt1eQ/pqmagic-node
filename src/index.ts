/**
 * pqmagic-node - Node.js bindings for PQMagic high-performance post-quantum cryptographic library
 * 
 * This library provides access to post-quantum cryptographic algorithms
 * including key encapsulation mechanisms (KEMs) and digital signatures,
 * with special support for context strings in ML-DSA and Aigis-Sig algorithms.
 * 
 * @example
 * ```typescript
 * import { KEM, Signature, getVersion, getEnabledKems } from 'pqmagic-node';
 * 
 * // Key Encapsulation Example
 * const kem = new KEM('ML-KEM-768');
 * const { publicKey, secretKey } = kem.generateKeypairSync();
 * const { ciphertext, sharedSecret } = kem.encapsulateSync(publicKey);
 * const decryptedSecret = kem.decapsulateSync(ciphertext, secretKey);
 * 
 * // Digital Signature Example
 * const sig = new Signature('ML-DSA-65');
 * const keyPair = sig.generateKeypairSync();
 * const message = Buffer.from('Hello, quantum world!');
 * const signature = sig.signSync(message, keyPair.secretKey);
 * const isValid = sig.verifySync(message, signature, keyPair.publicKey);
 * 
 * // Context String Example (ML-DSA)
 * const context = Buffer.from('document_v1.0_2024');
 * const contextSignature = sig.signWithContextSync(message, context, keyPair.secretKey);
 * const isContextValid = sig.verifyWithContextSync(message, contextSignature, context, keyPair.publicKey);
 * ```
 */

// Import classes and functions
import { KEM, getEnabledKems, isKemSupported, getKemDetails } from './lib/kem';
import {
  Signature,
  getEnabledSigs,
  isSigSupported,
  getSigDetails,
  supportsContextString,
} from './lib/signature';
import {
  getVersion,
  isSupported,
  secureRandom,
  getSystemInfo,
} from './lib/utils';

// Export main classes
export {
  KEM,
  getEnabledKems,
  isKemSupported,
  getKemDetails,
};

export {
  Signature,
  getEnabledSigs,
  isSigSupported,
  getSigDetails,
  supportsContextString,
};

export {
  getVersion,
  isSupported,
  secureRandom,
  getSystemInfo,
};

// Export all types
export * from './types';

// Re-export commonly used types for convenience
export type {
  KeyPair,
  EncapsulationResult,
  SignatureWithContext,
  AlgorithmDetails,
  KemAlgorithmDetails,
  SigAlgorithmDetails,
  KemAlgorithm,
  SigAlgorithm,
  PQMagicOptions,
  SystemInfo,
  BenchmarkResult,
} from './types';

/**
 * Library version information
 */
export const VERSION = {
  /**
   * pqmagic-node package version
   */
  PACKAGE: require('../package.json').version as string,
  
  /**
   * PQMagic library version
   */
  PQMAGIC: getVersion(),
  
  /**
   * PQMagic wrapper version
   */
  WRAPPER: '1.0.0',
};

/**
 * Default export containing main classes for convenience
 */
export default {
  KEM,
  Signature,
  getVersion,
  getEnabledKems,
  getEnabledSigs,
  isSupported,
  secureRandom,
  VERSION,
};