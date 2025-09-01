/**
 * Tests for utility functions
 */

import {
  getVersion,
  isSupported,
  secureRandom,
  getSystemInfo,
} from '../../src/lib/utils';

describe('Utility Functions', () => {
  describe('getVersion', () => {
    it('should return version string', () => {
      const version = getVersion();
      expect(typeof version).toBe('string');
      expect(version.length).toBeGreaterThan(0);
    });
  });

  describe('isSupported', () => {
    it('should return true for supported algorithms', () => {
      expect(isSupported('ML-KEM-768')).toBe(true);
      expect(isSupported('ML-DSA-65')).toBe(true);
    });

    it('should return false for unsupported algorithms', () => {
      expect(isSupported('NonExistentAlgorithm')).toBe(false);
    });
  });

  describe('secureRandom', () => {
    it('should generate random bytes', () => {
      const random = secureRandom(32);
      expect(Buffer.isBuffer(random)).toBe(true);
      expect(random.length).toBe(32);
    });

    it('should generate different random values', () => {
      const random1 = secureRandom(16);
      const random2 = secureRandom(16);
      expect(random1.equals(random2)).toBe(false);
    });

    it('should throw on invalid length', () => {
      expect(() => secureRandom(0)).toThrow();
      expect(() => secureRandom(-1)).toThrow();
      expect(() => secureRandom(2 * 1024 * 1024)).toThrow(); // > 1MB
    });
  });

  describe('getSystemInfo', () => {
    it('should return system information', () => {
      const info = getSystemInfo();
      expect(info).toHaveProperty('version');
      expect(info).toHaveProperty('platform');
      expect(info.version).toHaveProperty('package');
      expect(info.version).toHaveProperty('pqmagic');
      expect(info.platform).toHaveProperty('os');
      expect(info.platform).toHaveProperty('arch');
    });
  });
});