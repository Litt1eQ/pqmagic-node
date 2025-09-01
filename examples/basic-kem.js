/**
 * Basic KEM (Key Encapsulation Mechanism) example
 * 
 * This example demonstrates the basic usage of post-quantum 
 * key encapsulation using PQMagic algorithms.
 */

const { KEM, getEnabledKems, getKemDetails } = require('../lib/index');

async function basicKemExample() {
  console.log('=== PQMagic Node.js - Basic KEM Example ===\n');

  try {
    // List all available KEM algorithms
    const availableKems = getEnabledKems();
    console.log('Available KEM algorithms:');
    availableKems.forEach((alg, index) => {
      console.log(`  ${index + 1}. ${alg}`);
    });
    console.log();

    // Use ML-KEM-768 (NIST standardized algorithm)
    const algorithm = 'ML-KEM-768';
    console.log(`Using algorithm: ${algorithm}`);

    // Get algorithm details
    const details = getKemDetails(algorithm);
    console.log('Algorithm details:');
    console.log(`  Public key length: ${details.publicKeyLength} bytes`);
    console.log(`  Secret key length: ${details.secretKeyLength} bytes`);
    console.log(`  Ciphertext length: ${details.ciphertextLength} bytes`);
    console.log(`  Shared secret length: ${details.sharedSecretLength} bytes`);
    console.log(`  NIST security level: ${details.claimedNistLevel}`);
    console.log(`  IND-CCA secure: ${details.isIndCca}`);
    console.log();

    // Create KEM instance
    const kem = new KEM(algorithm);

    // Generate key pair (synchronous)
    console.log('Generating key pair...');
    const keyPair = kem.generateKeypairSync();
    console.log(`Generated public key (${keyPair.publicKey.length} bytes)`);
    console.log(`Generated secret key (${keyPair.secretKey.length} bytes)`);
    console.log();

    // Encapsulation (Alice generates shared secret and ciphertext)
    console.log('Performing encapsulation...');
    const encapResult = kem.encapsulateSync(keyPair.publicKey);
    console.log(`Generated ciphertext (${encapResult.ciphertext.length} bytes)`);
    console.log(`Generated shared secret (${encapResult.sharedSecret.length} bytes)`);
    console.log(`Shared secret (hex): ${encapResult.sharedSecret.toString('hex')}`);
    console.log();

    // Decapsulation (Bob recovers shared secret using secret key)
    console.log('Performing decapsulation...');
    const recoveredSecret = kem.decapsulateSync(encapResult.ciphertext, keyPair.secretKey);
    console.log(`Recovered shared secret (${recoveredSecret.length} bytes)`);
    console.log(`Recovered secret (hex): ${recoveredSecret.toString('hex')}`);
    console.log();

    // Verify that shared secrets match
    const secretsMatch = encapResult.sharedSecret.equals(recoveredSecret);
    console.log(`Shared secrets match: ${secretsMatch ? '✓ YES' : '✗ NO'}`);
    
    if (secretsMatch) {
      console.log('\n🎉 KEM operation completed successfully!');
      console.log('The shared secret can now be used for symmetric encryption.');
    } else {
      console.log('\n❌ KEM operation failed - secrets do not match!');
    }

  } catch (error) {
    console.error('Error:', error.message);
    console.error('Stack trace:', error.stack);
  }
}

async function asyncKemExample() {
  console.log('\n=== Async KEM Example ===\n');

  try {
    const algorithm = 'Kyber768'; // Use Kyber (pre-standardization version)
    console.log(`Using algorithm: ${algorithm}`);

    const kem = new KEM(algorithm);

    // Generate key pair (asynchronous)
    console.log('Generating key pair asynchronously...');
    const keyPair = await kem.generateKeypair();
    console.log('✓ Key pair generated');

    // Encapsulation (asynchronous)
    console.log('Performing encapsulation asynchronously...');
    const encapResult = await kem.encapsulate(keyPair.publicKey);
    console.log('✓ Encapsulation completed');

    // Decapsulation (asynchronous)
    console.log('Performing decapsulation asynchronously...');
    const recoveredSecret = await kem.decapsulate(encapResult.ciphertext, keyPair.secretKey);
    console.log('✓ Decapsulation completed');

    // Verify secrets match
    const secretsMatch = encapResult.sharedSecret.equals(recoveredSecret);
    console.log(`Shared secrets match: ${secretsMatch ? '✓ YES' : '✗ NO'}`);

    if (secretsMatch) {
      console.log('\n🎉 Async KEM operation completed successfully!');
    }

  } catch (error) {
    console.error('Async error:', error.message);
  }
}

async function aigiEncExample() {
  console.log('\n=== Aigis-Enc High-Performance Example ===\n');

  try {
    const algorithm = 'Aigis-Enc-3'; // PQMagic's proprietary high-performance algorithm
    console.log(`Using algorithm: ${algorithm} (Proprietary high-performance)`);

    const kem = new KEM(algorithm);
    const details = getKemDetails(algorithm);

    console.log(`Security level: ${details.claimedNistLevel}`);
    console.log(`Key sizes: PK=${details.publicKeyLength}, SK=${details.secretKeyLength}`);

    // Benchmark the performance
    const iterations = 100;
    console.log(`\nBenchmarking ${iterations} operations...`);
    
    const keyPair = kem.generateKeypairSync();
    
    const start = process.hrtime.bigint();
    for (let i = 0; i < iterations; i++) {
      const encap = kem.encapsulateSync(keyPair.publicKey);
      const decap = kem.decapsulateSync(encap.ciphertext, keyPair.secretKey);
      // Verify the last one
      if (i === iterations - 1) {
        const match = encap.sharedSecret.equals(decap);
        if (!match) throw new Error('Secret mismatch!');
      }
    }
    const end = process.hrtime.bigint();
    
    const totalTimeMs = Number(end - start) / 1000000;
    const avgTimeMs = totalTimeMs / iterations;
    const opsPerSec = 1000 / avgTimeMs;
    
    console.log(`Total time: ${totalTimeMs.toFixed(2)} ms`);
    console.log(`Average time per operation: ${avgTimeMs.toFixed(2)} ms`);
    console.log(`Operations per second: ${opsPerSec.toFixed(2)}`);
    
    console.log('\n🚀 Aigis-Enc high-performance KEM completed!');
    console.log('Note: Aigis-Enc provides enhanced performance over standard algorithms.');

  } catch (error) {
    if (error.message.includes('not supported')) {
      console.log('⚠️  Aigis-Enc algorithms are not available in this build');
      console.log('   This is expected if using the reference implementation');
    } else {
      console.error('Aigis-Enc error:', error.message);
    }
  }
}

// Run all examples
async function main() {
  await basicKemExample();
  await asyncKemExample();
  await aigiEncExample();
  
  console.log('\n=== Examples completed ===');
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = {
  basicKemExample,
  asyncKemExample,
  aigiEncExample
};