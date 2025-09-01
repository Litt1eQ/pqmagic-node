/**
 * Test setup configuration for pqmagic-node library
 */

// Global test timeout for cryptographic operations
jest.setTimeout(30000);

// Clean up after each test
afterEach(() => {
  jest.clearAllMocks();
});