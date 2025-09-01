# pqmagic-node

[![CI](https://github.com/Litt1eQ/pqmagic-node/workflows/CI/badge.svg)](https://github.com/Litt1eQ/pqmagic-node/actions)
[![npm version](https://badge.fury.io/js/pqmagic-node.svg)](https://www.npmjs.com/package/pqmagic-node)
[![codecov](https://codecov.io/gh/Litt1eQ/pqmagic-node/branch/main/graph/badge.svg)](https://codecov.io/gh/Litt1eQ/pqmagic-node)

Node.js bindings for the [PQMagic high-performance post-quantum cryptographic library](https://pqcrypto.dev/), providing access to cutting-edge post-quantum cryptographic algorithms with superior performance.

## Features

🚀 **High Performance**: Built on PQMagic's optimized implementations (~2x faster than liboqs)  
🔐 **Post-Quantum Cryptography**: Access to quantum-resistant cryptographic algorithms  
🔑 **Key Encapsulation**: Support for post-quantum key exchange mechanisms (KEMs)  
✍️ **Digital Signatures**: Post-quantum digital signature algorithms  
🧭 **Context String Support**: Advanced context string functionality for ML-DSA and Aigis-Sig  
🛡️ **Type Safe**: Full TypeScript support with comprehensive type definitions  
🧪 **Well Tested**: Extensive test suite with >95% code coverage  
🌍 **Cross Platform**: Supports Linux, macOS, and Windows  
⚡ **Async/Sync**: Both synchronous and asynchronous APIs  

## Supported Algorithms

### Key Encapsulation Mechanisms (KEMs)
- **ML-KEM**: `ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024` (NIST standardized)
- **Kyber**: `Kyber512`, `Kyber768`, `Kyber1024` (pre-standard)
- **Aigis-Enc**: `Aigis-Enc-1`, `Aigis-Enc-2`, `Aigis-Enc-3`, `Aigis-Enc-4` (high-performance proprietary)

### Digital Signatures
- **ML-DSA**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (NIST standardized, context support)
- **Dilithium**: `Dilithium2`, `Dilithium3`, `Dilithium5` (pre-standard)
- **SLH-DSA**: Multiple variants with SHA2, SHAKE, and SM3 hash functions
- **SPHINCS-Alpha**: Enhanced performance variants (proprietary)
- **Aigis-Sig**: `Aigis-Sig-1`, `Aigis-Sig-2`, `Aigis-Sig-3` (high-performance proprietary, context support)

*Algorithm availability depends on your PQMagic build configuration.*

## Installation

### Prerequisites

1. **Node.js 14+** (recommended: 18+)
2. **C++ compiler** (GCC, Clang, or MSVC)
3. **PQMagic library** ([installation guide](https://github.com/Litt1eQ/pqmagic-wrapper))

### Install the package

```bash
npm install https://github.com/Litt1eQ/pqmagic-node.git
```

## Quick Start

### Key Encapsulation (KEM)

```typescript
import { KEM } from 'pqmagic-node';

// Initialize a KEM instance with ML-KEM (NIST standard)
const kem = new KEM('ML-KEM-768');

// Generate key pair
const { publicKey, secretKey } = kem.generateKeypairSync();

// Encapsulate a shared secret
const { ciphertext, sharedSecret } = kem.encapsulateSync(publicKey);

// Decapsulate to recover the shared secret
const recoveredSecret = kem.decapsulateSync(ciphertext, secretKey);

console.log('Secrets match:', sharedSecret.equals(recoveredSecret));
```

### Digital Signatures

```typescript
import { Signature } from 'pqmagic-node';

// Initialize a signature instance with ML-DSA (NIST standard)
const sig = new Signature('ML-DSA-65');

// Generate key pair
const { publicKey, secretKey } = sig.generateKeypairSync();

// Sign a message
const message = Buffer.from('Hello, quantum world!');
const signature = sig.signSync(message, secretKey);

// Verify the signature
const isValid = sig.verifySync(message, signature, publicKey);

console.log('Signature valid:', isValid);
```

### Context String Support (ML-DSA & Aigis-Sig)

```typescript
import { Signature } from 'pqmagic-node';

const sig = new Signature('ML-DSA-65');
const { publicKey, secretKey } = sig.generateKeypairSync();

const message = Buffer.from('Smart contract transaction data');
const context = Buffer.from('smart_contract_v2.1_mainnet_2024');

// Sign with context string for additional security
const contextSignature = sig.signWithContextSync(message, context, secretKey);

// Verify with the same context string
const isValid = sig.verifyWithContextSync(message, contextSignature, context, publicKey);

console.log('Context signature valid:', isValid);
```

### Async/Await Support

```typescript
import { KEM, Signature } from 'pqmagic-node';

async function example() {
  const kem = new KEM('Aigis-Enc-3'); // High-performance algorithm
  
  // All operations support async/await
  const keyPair = await kem.generateKeypair();
  const encapResult = await kem.encapsulate(keyPair.publicKey);
  const sharedSecret = await kem.decapsulate(encapResult.ciphertext, keyPair.secretKey);
  
  console.log('Shared secret length:', sharedSecret.length);
}
```

## API Reference

### KEM Class

```typescript
class KEM {
  constructor(algorithm: string)
  
  // Sync methods
  generateKeypairSync(): KeyPair
  encapsulateSync(publicKey: Buffer): EncapsulationResult  
  decapsulateSync(ciphertext: Buffer, secretKey: Buffer): Buffer
  
  // Async methods
  generateKeypair(): Promise<KeyPair>
  encapsulate(publicKey: Buffer): Promise<EncapsulationResult>
  decapsulate(ciphertext: Buffer, secretKey: Buffer): Promise<Buffer>
  
  // Info methods
  getAlgorithmName(): string
  getAlgorithmDetails(): KemAlgorithmDetails
}
```

### Signature Class

```typescript
class Signature {
  constructor(algorithm: string)
  
  // Sync methods
  generateKeypairSync(): KeyPair
  signSync(message: Buffer, secretKey: Buffer): Buffer
  verifySync(message: Buffer, signature: Buffer, publicKey: Buffer): boolean
  signWithContextSync(message: Buffer, context: Buffer, secretKey: Buffer): Buffer
  verifyWithContextSync(message: Buffer, signature: Buffer, context: Buffer, publicKey: Buffer): boolean
  signWithNewKeySync(message: Buffer): { signature: Buffer; keyPair: KeyPair }
  
  // Async methods
  generateKeypair(): Promise<KeyPair>
  sign(message: Buffer, secretKey: Buffer): Promise<Buffer>
  verify(message: Buffer, signature: Buffer, publicKey: Buffer): Promise<boolean>
  signWithContext(message: Buffer, context: Buffer, secretKey: Buffer): Promise<Buffer>
  verifyWithContext(message: Buffer, signature: Buffer, context: Buffer, publicKey: Buffer): Promise<boolean>
  signWithNewKey(message: Buffer): Promise<{ signature: Buffer; keyPair: KeyPair }>
  
  // Info methods
  getAlgorithmName(): string
  getAlgorithmDetails(): SigAlgorithmDetails
  supportsContextStrings(): boolean
}
```

### Utility Functions

```typescript
// Algorithm discovery
getEnabledKems(): string[]
getEnabledSigs(): string[]
isSupported(algorithm: string): boolean
supportsContextString(algorithm: string): boolean

// Algorithm details
getKemDetails(algorithm: string): KemAlgorithmDetails
getSigDetails(algorithm: string): SigAlgorithmDetails

// Utilities
getVersion(): string
secureRandom(length: number): Buffer
getSystemInfo(): SystemInfo
benchmark(operation: () => any, iterations?: number): Promise<BenchmarkResult>

// Data conversion
bufferToHex(buffer: Buffer): string
hexToBuffer(hex: string): Buffer
bufferToBase64(buffer: Buffer): string
base64ToBuffer(base64: string): Buffer

// Security utilities
secureClear(buffer: Buffer): void
timingSafeEqual(buf1: Buffer, buf2: Buffer): boolean
```

## Advanced Usage

### Error Handling

```typescript
import { 
  KEM, 
  AlgorithmNotSupportedError,
  InvalidKeyLengthError,
  CryptographicOperationError,
  ContextStringNotSupportedError 
} from 'pqmagic-node';

try {
  const kem = new KEM('NonExistentAlgorithm');
} catch (error) {
  if (error instanceof AlgorithmNotSupportedError) {
    console.log('Algorithm not supported:', error.algorithm);
  }
}
```

### Performance Benchmarking

```typescript
import { KEM, benchmark } from 'pqmagic-node';

const kem = new KEM('Aigis-Enc-3');

async function benchmarkKem() {
  const keygenStats = await benchmark(
    () => kem.generateKeypairSync(),
    1000
  );
  
  console.log(`Keygen: ${keygenStats.operationsPerSecond.toFixed(2)} ops/sec`);
  console.log(`Average time: ${keygenStats.averageTimeMs.toFixed(2)} ms`);
}
```

### Configuration

```typescript
import { configure, getConfiguration } from 'pqmagic-node';

// Configure global options
configure({
  validateAlgorithms: true,
  secureMemory: true,
  validateContextStrings: true
});

console.log('Current config:', getConfiguration());
```

### System Information

```typescript
import { getSystemInfo, VERSION } from 'pqmagic-node';

console.log('Package version:', VERSION.PACKAGE);
console.log('PQMagic version:', VERSION.PQMAGIC);

const sysInfo = getSystemInfo();
console.log('Available algorithms:', sysInfo.algorithms);
console.log('Platform:', sysInfo.platform);
```

## Examples

See the [examples/](./examples/) directory for complete working examples:

- [Basic KEM Usage](./examples/basic-kem.js) - Key encapsulation examples with ML-KEM and Aigis-Enc
- [Basic Signatures](./examples/basic-signature.js) - Digital signature examples with context string support
- [Advanced Usage](./examples/advanced.js) - Performance benchmarking, hybrid protocols, and system information

## Performance

PQMagic provides approximately **2x performance improvement** over liboqs for most algorithms:

- **ML-KEM-1024**: ~1.7x faster keygen, ~2.1x faster encap/decap
- **ML-DSA-87**: ~2.3x faster sign, ~2.0x faster verify  
- **Aigis algorithms**: Significantly faster than comparable standard algorithms

See the [official PQMagic benchmarks](https://pqcrypto.dev/benchmarks/) for detailed performance data.

## Development

### Setup

```bash
# Clone the repository
git clone https://github.com/Litt1eQ/pqmagic-node.git
cd pqmagic-node

# Install dependencies
npm install

# Build the project
npm run build

# Run tests
npm test
```

### Available Scripts

```bash
npm run build         # Build everything
npm run build:native  # Build only native addon  
npm run build:ts      # Build only TypeScript
npm run clean         # Clean build artifacts
npm run test          # Run all tests
npm run test:unit     # Run unit tests only
npm run test:coverage # Run with coverage
npm run lint          # Lint and fix code
npm run docs          # Generate documentation
```

### Testing

The project includes comprehensive unit and integration tests:

```bash
# Run all tests
npm test

# Run specific test suites
npm run test:unit

# Run with coverage
npm run test:coverage
```

## Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/amazing-feature`
3. Make your changes and add tests
4. Ensure all tests pass: `npm test`
5. Commit your changes: `git commit -m 'Add amazing feature'`
6. Push to the branch: `git push origin feature/amazing-feature`
7. Open a Pull Request

## Security

This library implements cryptographic algorithms. Please note:

- ⚠️ **Post-quantum algorithms are relatively new** - use with appropriate caution in production
- 🔍 **Security audit recommended** for production deployments
- 🛡️ **Keep dependencies updated** to receive security fixes
- 📋 **Follow security best practices** when handling keys and sensitive data
- 🧪 **Test thoroughly** in your specific environment before deployment

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Acknowledgments

- [PQMagic team](https://pqcrypto.dev/) for the high-performance PQMagic library
- [Open Quantum Safe](https://openquantumsafe.org/) for inspiration and API design guidance
- The post-quantum cryptography research community
- NIST for standardizing post-quantum algorithms

## Links

- [PQMagic Library](https://pqcrypto.dev/)
- [NIST Post-Quantum Cryptography](https://csrc.nist.gov/Projects/post-quantum-cryptography)
- [Examples](./examples/)
- [Issues](https://github.com/Litt1eQ/pqmagic-node/issues)

---

Made with ❤️ for a quantum-safe future
