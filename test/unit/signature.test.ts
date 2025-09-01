/**
 * Tests for Signature functionality
 */

import {
  Signature,
  getEnabledSigs,
  isSigSupported,
  getSigDetails,
  supportsContextString,
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
} from '../../src/lib/signature';

describe('Signature', () => {
  const enabledSigs = getEnabledSigs();
  const testAlgorithm = enabledSigs.includes('ML-DSA-65') ? 'ML-DSA-65' : (enabledSigs[0] || 'ML-DSA-65');

  beforeAll(() => {
    if (enabledSigs.length === 0) {
      console.warn('No Signature algorithms are enabled. Some tests may be skipped.');
    }
  });

  describe('Utility functions', () => {
    describe('getEnabledSigs', () => {
      it('should return array of enabled signatures', () => {
        const sigs = getEnabledSigs();
        expect(Array.isArray(sigs)).toBe(true);
      });
    });

    describe('isSigSupported', () => {
      it('should return true for supported algorithms', () => {
        if (enabledSigs.length === 0) return;
        expect(isSigSupported(testAlgorithm)).toBe(true);
      });

      it('should return false for unsupported algorithms', () => {
        expect(isSigSupported('InvalidAlgorithm')).toBe(false);
      });
    });

    describe('getSigDetails', () => {
      it('should return algorithm details for valid algorithm', () => {
        if (enabledSigs.length === 0) return;
        const details = getSigDetails(testAlgorithm);
        expect(details).toHaveProperty('algorithm');
        expect(details).toHaveProperty('publicKeyLength');
        expect(details).toHaveProperty('secretKeyLength');
        expect(details).toHaveProperty('signatureLength');
        expect(typeof details.publicKeyLength).toBe('number');
        expect(typeof details.secretKeyLength).toBe('number');
        expect(typeof details.signatureLength).toBe('number');
      });

      it('should throw AlgorithmNotSupportedError for invalid algorithm', () => {
        expect(() => getSigDetails('InvalidAlgorithm')).toThrow(AlgorithmNotSupportedError);
      });
    });

    describe('supportsContextString', () => {
      it('should return boolean for valid algorithm', () => {
        if (enabledSigs.length === 0) return;
        const supports = supportsContextString(testAlgorithm);
        expect(typeof supports).toBe('boolean');
      });

      it('should return false for invalid algorithm', () => {
        expect(supportsContextString('InvalidAlgorithm')).toBe(false);
      });
    });
  });

  describe('Signature class', () => {
    describe('constructor', () => {
      it('should create Signature instance with valid algorithm', () => {
        if (enabledSigs.length === 0) return;
        expect(() => new Signature(testAlgorithm)).not.toThrow();
      });

      it('should throw AlgorithmNotSupportedError for invalid algorithm', () => {
        expect(() => new Signature('InvalidAlgorithm' as any)).toThrow(AlgorithmNotSupportedError);
      });
    });

    describe('getAlgorithmName', () => {
      it('should return algorithm name', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        expect(sig.getAlgorithmName()).toBe(testAlgorithm);
      });
    });

    describe('getAlgorithmDetails', () => {
      it('should return algorithm details', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const details = sig.getAlgorithmDetails();
        expect(details).toHaveProperty('algorithm');
        expect(details).toHaveProperty('publicKeyLength');
        expect(details).toHaveProperty('secretKeyLength');
        expect(details).toHaveProperty('signatureLength');
      });
    });

    describe('supportsContextString', () => {
      it('should return boolean indicating context support', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const supports = sig.supportsContextStrings();
        expect(typeof supports).toBe('boolean');
      });
    });

    describe('generateKeypairSync', () => {
      it('should generate keypair synchronously', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = sig.generateKeypairSync();
        
        expect(keyPair).toHaveProperty('publicKey');
        expect(keyPair).toHaveProperty('secretKey');
        expect(Buffer.isBuffer(keyPair.publicKey)).toBe(true);
        expect(Buffer.isBuffer(keyPair.secretKey)).toBe(true);
        expect(keyPair.publicKey.length).toBeGreaterThan(0);
        expect(keyPair.secretKey.length).toBeGreaterThan(0);
      });
    });

    describe('generateKeypair', () => {
      it('should generate keypair asynchronously', async () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = await sig.generateKeypair();
        
        expect(keyPair).toHaveProperty('publicKey');
        expect(keyPair).toHaveProperty('secretKey');
        expect(Buffer.isBuffer(keyPair.publicKey)).toBe(true);
        expect(Buffer.isBuffer(keyPair.secretKey)).toBe(true);
      });
    });

    describe('signSync', () => {
      it('should sign message synchronously', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = sig.generateKeypairSync();
        const message = Buffer.from('test message');
        const signature = sig.signSync(message, keyPair.secretKey);
        
        expect(Buffer.isBuffer(signature)).toBe(true);
        expect(signature.length).toBeGreaterThan(0);
      });
    });

    describe('sign', () => {
      it('should sign message asynchronously', async () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = await sig.generateKeypair();
        const message = Buffer.from('test message');
        const signature = await sig.sign(message, keyPair.secretKey);
        
        expect(Buffer.isBuffer(signature)).toBe(true);
        expect(signature.length).toBeGreaterThan(0);
      });
    });

    describe('verifySync', () => {
      it('should verify signature synchronously', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = sig.generateKeypairSync();
        const message = Buffer.from('test message');
        const signature = sig.signSync(message, keyPair.secretKey);
        const isValid = sig.verifySync(message, signature, keyPair.publicKey);
        
        expect(isValid).toBe(true);
      });

      it('should reject invalid signature', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = sig.generateKeypairSync();
        const message = Buffer.from('test message');
        const signature = sig.signSync(message, keyPair.secretKey);
        
        // Modify message
        const wrongMessage = Buffer.from('wrong message');
        const isValid = sig.verifySync(wrongMessage, signature, keyPair.publicKey);
        
        expect(isValid).toBe(false);
      });
    });

    describe('verify', () => {
      it('should verify signature asynchronously', async () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const keyPair = await sig.generateKeypair();
        const message = Buffer.from('test message');
        const signature = await sig.sign(message, keyPair.secretKey);
        const isValid = await sig.verify(message, signature, keyPair.publicKey);
        
        expect(isValid).toBe(true);
      });
    });

    describe('Context string support', () => {
      it('should handle context strings if supported', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        
        if (sig.supportsContextStrings()) {
          const keyPair = sig.generateKeypairSync();
          const message = Buffer.from('test message');
          const context = Buffer.from('test context');
          
          const signature = sig.signWithContextSync(message, context, keyPair.secretKey);
          expect(Buffer.isBuffer(signature)).toBe(true);
          
          const isValid = sig.verifyWithContextSync(message, signature, context, keyPair.publicKey);
          expect(isValid).toBe(true);
          
          // Wrong context should fail
          const wrongContext = Buffer.from('wrong context');
          const isValidWrong = sig.verifyWithContextSync(message, signature, wrongContext, keyPair.publicKey);
          expect(isValidWrong).toBe(false);
        }
      });

      it('should handle async context strings if supported', async () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        
        if (sig.supportsContextStrings()) {
          const keyPair = await sig.generateKeypair();
          const message = Buffer.from('test message');
          const context = Buffer.from('test context');
          
          const signature = await sig.signWithContext(message, context, keyPair.secretKey);
          expect(Buffer.isBuffer(signature)).toBe(true);
          
          const isValid = await sig.verifyWithContext(message, signature, context, keyPair.publicKey);
          expect(isValid).toBe(true);
        }
      });
    });

    describe('Integration tests', () => {
      it('should perform complete signature operation', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const message = Buffer.from('Hello, quantum world!');
        
        // Generate keypair
        const keyPair = sig.generateKeypairSync();
        expect(keyPair.publicKey.length).toBeGreaterThan(0);
        expect(keyPair.secretKey.length).toBeGreaterThan(0);
        
        // Sign message
        const signature = sig.signSync(message, keyPair.secretKey);
        expect(signature.length).toBeGreaterThan(0);
        
        // Verify signature
        const isValid = sig.verifySync(message, signature, keyPair.publicKey);
        expect(isValid).toBe(true);
      });

      it('should perform complete async signature operation', async () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const message = Buffer.from('Hello, quantum world!');
        
        // Generate keypair
        const keyPair = await sig.generateKeypair();
        expect(keyPair.publicKey.length).toBeGreaterThan(0);
        expect(keyPair.secretKey.length).toBeGreaterThan(0);
        
        // Sign message
        const signature = await sig.sign(message, keyPair.secretKey);
        expect(signature.length).toBeGreaterThan(0);
        
        // Verify signature
        const isValid = await sig.verify(message, signature, keyPair.publicKey);
        expect(isValid).toBe(true);
      });

      it('should generate different keypairs on successive calls', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        
        const keyPair1 = sig.generateKeypairSync();
        const keyPair2 = sig.generateKeypairSync();
        
        expect(keyPair1.publicKey.equals(keyPair2.publicKey)).toBe(false);
        expect(keyPair1.secretKey.equals(keyPair2.secretKey)).toBe(false);
      });

      it('should generate different signatures for same message with different keys', () => {
        if (enabledSigs.length === 0) return;
        const sig = new Signature(testAlgorithm);
        const message = Buffer.from('test message');
        
        const keyPair1 = sig.generateKeypairSync();
        const keyPair2 = sig.generateKeypairSync();
        
        const signature1 = sig.signSync(message, keyPair1.secretKey);
        const signature2 = sig.signSync(message, keyPair2.secretKey);
        
        expect(signature1.equals(signature2)).toBe(false);
        
        // Each signature should be valid with its respective key
        expect(sig.verifySync(message, signature1, keyPair1.publicKey)).toBe(true);
        expect(sig.verifySync(message, signature2, keyPair2.publicKey)).toBe(true);
        
        // But not with the other key
        expect(sig.verifySync(message, signature1, keyPair2.publicKey)).toBe(false);
        expect(sig.verifySync(message, signature2, keyPair1.publicKey)).toBe(false);
      });
    });
  });
});