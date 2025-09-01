/**
 * Utility functions for PQMagic Node.js bindings
 */

import {
  SystemInfo,
} from '../types';

// Import native bindings
// eslint-disable-next-line @typescript-eslint/no-var-requires
const native = require('../../build/Release/pqmagic_node.node');

/**
 * Get the PQMagic library version
 */
export function getVersion(): string {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.getVersion() as string;
  } catch (error) {
    return 'unknown';
  }
}

/**
 * Check if an algorithm is supported (for either KEM or Signature)
 */
export function isSupported(algorithm: string): boolean {
  try {
    // Check both KEM and signature algorithms
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    const kemSupported = native.isKemSupported ? native.isKemSupported(algorithm) as boolean : false;
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    const sigSupported = native.isSigSupported ? native.isSigSupported(algorithm) as boolean : false;
    
    return kemSupported || sigSupported;
  } catch (error) {
    return false;
  }
}

/**
 * Generate cryptographically secure random bytes
 */
export function secureRandom(length: number): Buffer {
  if (typeof length !== 'number' || length <= 0 || length > 1024 * 1024) {
    throw new Error('Invalid length: must be a positive number up to 1MB');
  }
  
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.secureRandom(length) as Buffer;
  } catch (error) {
    throw new Error('Failed to generate secure random bytes');
  }
}

/**
 * Get system information including supported algorithms
 */
export function getSystemInfo(): SystemInfo {
  try {
    // eslint-disable-next-line @typescript-eslint/no-unsafe-call
    return native.getSystemInfo() as SystemInfo;
  } catch (error) {
    throw new Error('Failed to get system information');
  }
}