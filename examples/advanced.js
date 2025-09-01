/**
 * Advanced PQMagic usage examples
 * 
 * This example demonstrates advanced features including:
 * - Performance benchmarking
 * - Hybrid key exchange protocols
 * - Algorithm comparison
 * - Error handling patterns
 * - System information
 */

const {
  KEM,
  Signature,
  getVersion,
  getSystemInfo,
  getEnabledKems,
  getEnabledSigs,
  secureRandom,
  VERSION
} = require('../lib/index');

async function systemInformationExample() {
  console.log('=== PQMagic Node.js - Advanced Examples ===\n');

  try {
    // Display version information
    console.log('Version Information:');
    console.log(`  Package version: ${VERSION.PACKAGE}`);
    console.log(`  PQMagic library: ${VERSION.PQMAGIC}`);
    console.log(`  Wrapper version: ${VERSION.WRAPPER}`);
    console.log();

    // Get detailed system information
    const sysInfo = getSystemInfo();
    console.log('System Information:');
    console.log(`  OS: ${sysInfo.platform.os}`);
    console.log(`  Architecture: ${sysInfo.platform.arch}`);
    console.log();

    const kemAlgorithms = getEnabledKems();
    const sigAlgorithms = getEnabledSigs();

    console.log(`Available algorithms: ${kemAlgorithms.length + sigAlgorithms.length} total`);
    console.log(`  KEMs: ${kemAlgorithms.length}`);
    console.log(`  Signatures: ${sigAlgorithms.length}`);
    console.log();

    // Show some algorithm examples
    console.log('Sample KEM algorithms:');
    kemAlgorithms.slice(0, 3).forEach(alg => console.log(`  - ${alg}`));
    
    console.log('Sample Signature algorithms:');
    sigAlgorithms.slice(0, 3).forEach(alg => console.log(`  - ${alg}`));
    console.log();

  } catch (error) {
    console.error('System information error:', error.message);
  }
}

async function performanceBenchmarkExample() {
  console.log('=== Performance Benchmark Example ===\n');

  try {
    const algorithms = [
      { type: 'KEM', name: 'ML-KEM-768' },
      { type: 'KEM', name: 'Kyber768' },
      { type: 'Signature', name: 'ML-DSA-65' },
      { type: 'Signature', name: 'Dilithium3' }
    ];

    for (const algo of algorithms) {
      console.log(`Benchmarking ${algo.name}...`);
      
      try {
        if (algo.type === 'KEM') {
          await benchmarkKem(algo.name);
        } else {
          await benchmarkSignature(algo.name);
        }
      } catch (error) {
        console.log(`  ⚠️ ${algo.name}: ${error.message}`);
      }
      console.log();
    }

  } catch (error) {
    console.error('Benchmark error:', error.message);
  }
}

async function benchmarkKem(algorithmName) {
  const kem = new KEM(algorithmName);
  const iterations = 10;
  
  // Benchmark key generation
  let start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) {
    kem.generateKeypairSync();
  }
  let end = process.hrtime.bigint();
  const keygenTime = Number(end - start) / 1000000 / iterations;
  
  // Benchmark encap/decap
  const keyPair = kem.generateKeypairSync();
  start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) {
    const encapResult = kem.encapsulateSync(keyPair.publicKey);
    kem.decapsulateSync(encapResult.ciphertext, keyPair.secretKey);
  }
  end = process.hrtime.bigint();
  const encapTime = Number(end - start) / 1000000 / iterations;
  
  console.log(`  Key generation: ${keygenTime.toFixed(2)} ms/op`);
  console.log(`  Encap/Decap: ${encapTime.toFixed(2)} ms/op`);
  console.log(`  Total ops/sec: ${(1000 / (keygenTime + encapTime)).toFixed(2)}`);
}

async function benchmarkSignature(algorithmName) {
  const sig = new Signature(algorithmName);
  const iterations = 5; // Signatures are typically slower
  const message = Buffer.from('Benchmark message for performance testing', 'utf8');
  
  // Benchmark key generation
  let start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) {
    sig.generateKeypairSync();
  }
  let end = process.hrtime.bigint();
  const keygenTime = Number(end - start) / 1000000 / iterations;
  
  // Benchmark sign/verify
  const keyPair = sig.generateKeypairSync();
  start = process.hrtime.bigint();
  for (let i = 0; i < iterations; i++) {
    const signature = sig.signSync(message, keyPair.secretKey);
    sig.verifySync(message, signature, keyPair.publicKey);
  }
  end = process.hrtime.bigint();
  const signTime = Number(end - start) / 1000000 / iterations;
  
  console.log(`  Key generation: ${keygenTime.toFixed(2)} ms/op`);
  console.log(`  Sign/Verify: ${signTime.toFixed(2)} ms/op`);
  console.log(`  Total ops/sec: ${(1000 / (keygenTime + signTime)).toFixed(2)}`);
}

async function hybridKeyExchangeExample() {
  console.log('=== Hybrid Key Exchange Protocol Example ===\n');

  try {
    // Simulate a hybrid protocol using multiple KEM algorithms
    const classicalAlgorithm = 'Kyber768';      // Pre-standardization
    const nistAlgorithm = 'ML-KEM-768';         // NIST standardized
    const proprietaryAlgorithm = 'Aigis-Enc-2'; // High-performance

    console.log('Setting up hybrid key exchange with multiple algorithms...');
    console.log(`  Classical: ${classicalAlgorithm}`);
    console.log(`  NIST: ${nistAlgorithm}`);
    console.log(`  Proprietary: ${proprietaryAlgorithm}`);
    console.log();

    // Initialize KEMs
    const kems = {
      classical: new KEM(classicalAlgorithm),
      nist: new KEM(nistAlgorithm),
      proprietary: new KEM(proprietaryAlgorithm)
    };

    // Alice generates key pairs
    console.log('Alice: Generating key pairs...');
    const aliceKeys = {
      classical: kems.classical.generateKeypairSync(),
      nist: kems.nist.generateKeypairSync(),
      proprietary: kems.proprietary.generateKeypairSync()
    };

    // Bob performs encapsulation with all algorithms
    console.log('Bob: Performing encapsulation with all algorithms...');
    const bobEncaps = {
      classical: kems.classical.encapsulateSync(aliceKeys.classical.publicKey),
      nist: kems.nist.encapsulateSync(aliceKeys.nist.publicKey),
      proprietary: kems.proprietary.encapsulateSync(aliceKeys.proprietary.publicKey)
    };

    // Alice performs decapsulation
    console.log('Alice: Recovering shared secrets...');
    const aliceSecrets = {
      classical: kems.classical.decapsulateSync(bobEncaps.classical.ciphertext, aliceKeys.classical.secretKey),
      nist: kems.nist.decapsulateSync(bobEncaps.nist.ciphertext, aliceKeys.nist.secretKey),
      proprietary: kems.proprietary.decapsulateSync(bobEncaps.proprietary.ciphertext, aliceKeys.proprietary.secretKey)
    };

    // Verify all secrets match
    const secretsMatch = {
      classical: bobEncaps.classical.sharedSecret.equals(aliceSecrets.classical),
      nist: bobEncaps.nist.sharedSecret.equals(aliceSecrets.nist),
      proprietary: bobEncaps.proprietary.sharedSecret.equals(aliceSecrets.proprietary)
    };

    console.log('Verification results:');
    Object.entries(secretsMatch).forEach(([alg, match]) => {
      console.log(`  ${alg}: ${match ? '✓ SUCCESS' : '✗ FAILED'}`);
    });

    // Combine all shared secrets using XOR (simple key derivation)
    console.log('\nDeriving final hybrid key...');
    const hybridKey = Buffer.alloc(32); // 256-bit final key
    
    [aliceSecrets.classical, aliceSecrets.nist, aliceSecrets.proprietary].forEach(secret => {
      for (let i = 0; i < hybridKey.length; i++) {
        hybridKey[i] ^= secret[i % secret.length];
      }
    });

    console.log(`Final hybrid key: ${hybridKey.toString('hex')}`);
    console.log('✓ Hybrid key exchange completed successfully!');
    console.log('\nNote: In production, use proper key derivation functions (KDF) instead of XOR.');

  } catch (error) {
    if (error.message.includes('not supported')) {
      console.log('⚠️  Some algorithms not available in this build - using fallback');
      await simpleHybridKeyExchange();
    } else {
      console.error('Hybrid key exchange error:', error.message);
    }
  }
}

async function simpleHybridKeyExchange() {
  // Fallback hybrid protocol with only standard algorithms
  const alg1 = 'ML-KEM-768';
  const alg2 = 'Kyber768';
  
  console.log(`Fallback hybrid protocol: ${alg1} + ${alg2}`);
  
  const kem1 = new KEM(alg1);
  const kem2 = new KEM(alg2);
  
  const keys1 = kem1.generateKeypairSync();
  const keys2 = kem2.generateKeypairSync();
  
  const encap1 = kem1.encapsulateSync(keys1.publicKey);
  const encap2 = kem2.encapsulateSync(keys2.publicKey);
  
  const secret1 = kem1.decapsulateSync(encap1.ciphertext, keys1.secretKey);
  const secret2 = kem2.decapsulateSync(encap2.ciphertext, keys2.secretKey);
  
  const hybridKey = Buffer.alloc(32);
  for (let i = 0; i < hybridKey.length; i++) {
    hybridKey[i] = secret1[i % secret1.length] ^ secret2[i % secret2.length];
  }
  
  console.log(`Hybrid key: ${hybridKey.toString('hex')}`);
  console.log('✓ Simple hybrid key exchange completed!');
}

async function errorHandlingExample() {
  console.log('=== Error Handling Patterns Example ===\n');

  // Test various error conditions
  const errorTests = [
    {
      name: 'Invalid KEM algorithm',
      test: () => new KEM('NonExistentAlgorithm')
    },
    {
      name: 'Invalid signature algorithm',
      test: () => new Signature('InvalidSigAlgorithm')
    },
    {
      name: 'Invalid key length for encapsulation',
      test: () => {
        const kem = new KEM('ML-KEM-768');
        return kem.encapsulateSync(Buffer.alloc(10)); // Too short
      }
    },
    {
      name: 'Invalid random length',
      test: () => secureRandom(-1)
    },
    {
      name: 'Large random request',
      test: () => secureRandom(2 * 1024 * 1024) // > 1MB
    }
  ];

  for (const errorTest of errorTests) {
    try {
      console.log(`Testing: ${errorTest.name}`);
      errorTest.test();
      console.log('  ⚠️  Expected error but none occurred');
    } catch (error) {
      console.log(`  ✓ Caught expected error: ${error.message}`);
    }
  }
  console.log();
}

async function secureRandomExample() {
  console.log('=== Secure Random Generation Example ===\n');

  try {
    // Generate various sizes of random data
    const sizes = [16, 32, 64, 256];
    
    console.log('Generating secure random data:');
    for (const size of sizes) {
      const random = secureRandom(size);
      console.log(`  ${size} bytes: ${random.toString('hex').substring(0, 32)}...`);
    }
    console.log();

    // Demonstrate randomness (should be different each time)
    console.log('Demonstrating randomness (consecutive 32-byte generations):');
    for (let i = 0; i < 3; i++) {
      const random = secureRandom(32);
      console.log(`  ${i + 1}: ${random.toString('hex').substring(0, 32)}...`);
    }
    console.log();

  } catch (error) {
    console.error('Random generation error:', error.message);
  }
}

// Run all advanced examples
async function main() {
  await systemInformationExample();
  await performanceBenchmarkExample();
  await hybridKeyExchangeExample();
  await errorHandlingExample();
  await secureRandomExample();
  
  console.log('=== Advanced examples completed ===');
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = {
  systemInformationExample,
  performanceBenchmarkExample,
  hybridKeyExchangeExample,
  errorHandlingExample,
  secureRandomExample
};