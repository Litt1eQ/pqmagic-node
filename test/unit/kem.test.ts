/**
 * Tests for KEM (Key Encapsulation Mechanism) functionality
 */

import {
  KEM,
  getEnabledKems,
  isKemSupported,
  getKemDetails,
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
} from '../../src/lib/kem';

describe('KEM (Key Encapsulation Mechanism)', () => {
  const enabledKems = getEnabledKems();
  const testAlgorithm = enabledKems.includes('ML-KEM-768') ? 'ML-KEM-768' : (enabledKems[0] || 'ML-KEM-768');

  beforeAll(() => {
    if (enabledKems.length === 0) {
      console.warn('No KEM algorithms are enabled. Some tests may be skipped.');
    }
  });

  describe('Utility functions', () => {
    describe('getEnabledKems', () => {
      it('should return array of enabled KEMs', () => {
        const kems = getEnabledKems();
        expect(Array.isArray(kems)).toBe(true);
      });
    });

    describe('isKemSupported', () => {
      it('should return true for supported algorithms', () => {
        if (enabledKems.length === 0) return;
        expect(isKemSupported(testAlgorithm)).toBe(true);
      });

      it('should return false for unsupported algorithms', () => {
        expect(isKemSupported('InvalidAlgorithm')).toBe(false);
      });
    });

    describe('getKemDetails', () => {
      it('should return algorithm details for valid algorithm', () => {
        if (enabledKems.length === 0) return;
        const details = getKemDetails(testAlgorithm);
        expect(details).toHaveProperty('algorithm');
        expect(details).toHaveProperty('publicKeyLength');
        expect(details).toHaveProperty('secretKeyLength');
        expect(details).toHaveProperty('ciphertextLength');
        expect(details).toHaveProperty('sharedSecretLength');
        expect(typeof details.publicKeyLength).toBe('number');
        expect(typeof details.secretKeyLength).toBe('number');
        expect(typeof details.ciphertextLength).toBe('number');
        expect(typeof details.sharedSecretLength).toBe('number');
      });

      it('should throw AlgorithmNotSupportedError for invalid algorithm', () => {
        expect(() => getKemDetails('InvalidAlgorithm')).toThrow(AlgorithmNotSupportedError);
      });
    });
  });

  describe('KEM class', () => {
    describe('constructor', () => {
      it('should create KEM instance with valid algorithm', () => {
        if (enabledKems.length === 0) return;
        expect(() => new KEM(testAlgorithm)).not.toThrow();
      });

      it('should throw AlgorithmNotSupportedError for invalid algorithm', () => {
        expect(() => new KEM('InvalidAlgorithm' as any)).toThrow(AlgorithmNotSupportedError);
      });
    });

    describe('getAlgorithmName', () => {
      it('should return algorithm name', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        expect(kem.getAlgorithmName()).toBe(testAlgorithm);
      });
    });

    describe('getAlgorithmDetails', () => {
      it('should return algorithm details', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const details = kem.getAlgorithmDetails();
        expect(details).toHaveProperty('algorithm');
        expect(details).toHaveProperty('publicKeyLength');
        expect(details).toHaveProperty('secretKeyLength');
        expect(details).toHaveProperty('ciphertextLength');
        expect(details).toHaveProperty('sharedSecretLength');
      });
    });

    describe('generateKeypairSync', () => {
      it('should generate keypair synchronously', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = kem.generateKeypairSync();
        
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
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = await kem.generateKeypair();
        
        expect(keyPair).toHaveProperty('publicKey');
        expect(keyPair).toHaveProperty('secretKey');
        expect(Buffer.isBuffer(keyPair.publicKey)).toBe(true);
        expect(Buffer.isBuffer(keyPair.secretKey)).toBe(true);
      });
    });

    describe('encapsulateSync', () => {
      it('should encapsulate synchronously', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = kem.generateKeypairSync();
        const result = kem.encapsulateSync(keyPair.publicKey);
        
        expect(result).toHaveProperty('ciphertext');
        expect(result).toHaveProperty('sharedSecret');
        expect(Buffer.isBuffer(result.ciphertext)).toBe(true);
        expect(Buffer.isBuffer(result.sharedSecret)).toBe(true);
      });

      it('should throw InvalidKeyLengthError for invalid public key', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const invalidKey = Buffer.alloc(10); // Too short
        expect(() => kem.encapsulateSync(invalidKey)).toThrow();
      });
    });

    describe('encapsulate', () => {
      it('should encapsulate asynchronously', async () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = await kem.generateKeypair();
        const result = await kem.encapsulate(keyPair.publicKey);
        
        expect(result).toHaveProperty('ciphertext');
        expect(result).toHaveProperty('sharedSecret');
        expect(Buffer.isBuffer(result.ciphertext)).toBe(true);
        expect(Buffer.isBuffer(result.sharedSecret)).toBe(true);
      });
    });

    describe('decapsulateSync', () => {
      it('should decapsulate synchronously', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = kem.generateKeypairSync();
        const encapsulation = kem.encapsulateSync(keyPair.publicKey);
        const decryptedSecret = kem.decapsulateSync(encapsulation.ciphertext, keyPair.secretKey);
        
        expect(Buffer.isBuffer(decryptedSecret)).toBe(true);
        expect(decryptedSecret.equals(encapsulation.sharedSecret)).toBe(true);
      });
    });

    describe('decapsulate', () => {
      it('should decapsulate asynchronously', async () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        const keyPair = await kem.generateKeypair();
        const encapsulation = await kem.encapsulate(keyPair.publicKey);
        const decryptedSecret = await kem.decapsulate(encapsulation.ciphertext, keyPair.secretKey);
        
        expect(Buffer.isBuffer(decryptedSecret)).toBe(true);
        expect(decryptedSecret.equals(encapsulation.sharedSecret)).toBe(true);
      });
    });

    describe('Integration tests', () => {
      it('should perform complete KEM operation', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        
        // Generate keypair
        const keyPair = kem.generateKeypairSync();
        expect(keyPair.publicKey.length).toBeGreaterThan(0);
        expect(keyPair.secretKey.length).toBeGreaterThan(0);
        
        // Encapsulate
        const encapsulation = kem.encapsulateSync(keyPair.publicKey);
        expect(encapsulation.ciphertext.length).toBeGreaterThan(0);
        expect(encapsulation.sharedSecret.length).toBeGreaterThan(0);
        
        // Decapsulate
        const decryptedSecret = kem.decapsulateSync(encapsulation.ciphertext, keyPair.secretKey);
        expect(decryptedSecret.equals(encapsulation.sharedSecret)).toBe(true);
      });

      it('should perform complete async KEM operation', async () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        
        // Generate keypair
        const keyPair = await kem.generateKeypair();
        expect(keyPair.publicKey.length).toBeGreaterThan(0);
        expect(keyPair.secretKey.length).toBeGreaterThan(0);
        
        // Encapsulate
        const encapsulation = await kem.encapsulate(keyPair.publicKey);
        expect(encapsulation.ciphertext.length).toBeGreaterThan(0);
        expect(encapsulation.sharedSecret.length).toBeGreaterThan(0);
        
        // Decapsulate
        const decryptedSecret = await kem.decapsulate(encapsulation.ciphertext, keyPair.secretKey);
        expect(decryptedSecret.equals(encapsulation.sharedSecret)).toBe(true);
      });

      it('should generate different keypairs on successive calls', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        
        const keyPair1 = kem.generateKeypairSync();
        const keyPair2 = kem.generateKeypairSync();
        
        expect(keyPair1.publicKey.equals(keyPair2.publicKey)).toBe(false);
        expect(keyPair1.secretKey.equals(keyPair2.secretKey)).toBe(false);
      });

      it('should generate different shared secrets for different keypairs', () => {
        if (enabledKems.length === 0) return;
        const kem = new KEM(testAlgorithm);
        
        const keyPair1 = kem.generateKeypairSync();
        const keyPair2 = kem.generateKeypairSync();
        
        const encapsulation1 = kem.encapsulateSync(keyPair1.publicKey);
        const encapsulation2 = kem.encapsulateSync(keyPair2.publicKey);
        
        expect(encapsulation1.sharedSecret.equals(encapsulation2.sharedSecret)).toBe(false);
      });
    });
  });
});