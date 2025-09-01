/**
 * Basic Digital Signature example
 *
 * This example demonstrates the usage of post-quantum
 * digital signatures using PQMagic algorithms, including
 * context string support for ML-DSA and Aigis-Sig.
 */

const { Signature, getEnabledSigs, getSigDetails, supportsContextString } = require('../lib/index');

async function basicSignatureExample() {
  console.log('=== PQMagic Node.js - Basic Signature Example ===\n');

  try {
    // List all available signature algorithms
    const availableSigs = getEnabledSigs();
    console.log('Available signature algorithms:');
    availableSigs.forEach((alg, index) => {
      const hasContext = supportsContextString(alg) ? ' (Context Support)' : '';
      console.log(`  ${index + 1}. ${alg}${hasContext}`);
    });
    console.log();

    // Use ML-DSA-65 (NIST standardized algorithm with context support)
    const algorithm = 'ML-DSA-65';
    console.log(`Using algorithm: ${algorithm}`);

    // Get algorithm details
    const details = getSigDetails(algorithm);
    console.log('Algorithm details:');
    console.log(`  Public key length: ${details.publicKeyLength} bytes`);
    console.log(`  Secret key length: ${details.secretKeyLength} bytes`);
    console.log(`  Signature length: ${details.signatureLength} bytes`);
    console.log(`  NIST security level: ${details.claimedNistLevel}`);
    console.log(`  EUF-CMA secure: ${details.isEufCma}`);
    console.log(`  SUF-CMA secure: ${details.isSufCma}`);
    console.log(`  Context string support: ${details.supportsContextString}`);
    console.log();

    // Create signature instance
    const sig = new Signature(algorithm);

    // Generate key pair (synchronous)
    console.log('Generating key pair...');
    const keyPair = sig.generateKeypairSync();
    console.log(`Generated public key (${keyPair.publicKey.length} bytes)`);
    console.log(`Generated secret key (${keyPair.secretKey.length} bytes)`);
    console.log();

    // Sign a message
    const message = Buffer.from('Hello, quantum-safe world! This is a test message for PQMagic.', 'utf8');
    console.log(`Message to sign: "${message.toString('utf8')}"`);
    console.log(`Message length: ${message.length} bytes`);
    console.log();

    console.log('Signing message...');
    const signature = sig.signSync(message, keyPair.secretKey);
    console.log(`Generated signature (${signature.length} bytes)`);
    console.log();

    // Verify signature
    console.log('Verifying signature...');
    const isValid = sig.verifySync(message, signature, keyPair.publicKey);
    console.log(`Signature valid: ${isValid ? '✓ YES' : '✗ NO'}`);

    if (isValid) {
      console.log('\n🎉 Basic signature operation completed successfully!');
    } else {
      console.log('\n❌ Signature verification failed!');
    }

    // Test with modified message (should fail)
    console.log('\nTesting signature with modified message...');
    const modifiedMessage = Buffer.from('Hello, quantum-safe world! This is a MODIFIED test message.', 'utf8');
    const isValidModified = sig.verifySync(modifiedMessage, signature, keyPair.publicKey);
    console.log(`Modified message signature valid: ${isValidModified ? '✗ UNEXPECTED' : '✓ NO (Expected)'}`);

  } catch (error) {
    console.error('Error:', error.message);
    console.error('Stack trace:', error.stack);
  }
}

async function contextStringExample() {
  console.log('\n=== Context String Support Example ===\n');

  try {
    const algorithm = 'ML-DSA-65';
    console.log(`Using algorithm: ${algorithm} (with context string support)`);

    const sig = new Signature(algorithm);
    const keyPair = sig.generateKeypairSync();

    // Message and context
    const message = Buffer.from('Smart contract transaction: Transfer 100 tokens to Alice', 'utf8');
    const context = Buffer.from('smart_contract_v2.1_mainnet_2024', 'utf8');

    console.log(`Message: "${message.toString('utf8')}"`);
    console.log(`Context: "${context.toString('utf8')}"`);
    console.log();

    // Sign with context string
    console.log('Signing with context string...');
    const contextSignature = sig.signWithContextSync(message, context, keyPair.secretKey);
    console.log(`Generated context signature (${contextSignature.length} bytes)`);
    console.log();

    // Verify with correct context
    console.log('Verifying with correct context...');
    const isValidWithContext = sig.verifyWithContextSync(message, contextSignature, context, keyPair.publicKey);
    console.log(`Context signature valid: ${isValidWithContext ? '✓ YES' : '✗ NO'}`);

    // Verify with wrong context (should fail)
    console.log('Verifying with wrong context...');
    const wrongContext = Buffer.from('wrong_context_v1.0', 'utf8');
    const isValidWrongContext = sig.verifyWithContextSync(message, contextSignature, wrongContext, keyPair.publicKey);
    console.log(`Wrong context signature valid: ${isValidWrongContext ? '✗ UNEXPECTED' : '✓ NO (Expected)'}`);

    // Verify without context (should fail)
    console.log('Verifying context signature without context...');
    const normalSig = sig.signSync(message, keyPair.secretKey);
    const contextSigAsNormal = sig.verifySync(message, contextSignature, keyPair.publicKey);
    console.log(`Context signature as normal: ${contextSigAsNormal ? '✗ UNEXPECTED' : '✓ NO (Expected)'}`);

    if (isValidWithContext && !isValidWrongContext && !contextSigAsNormal) {
      console.log('\n🎉 Context string operations completed successfully!');
      console.log('Context strings provide additional security by binding signatures to specific use cases.');
    }

  } catch (error) {
    console.error('Context string error:', error.message);
  }
}

async function asyncSignatureExample() {
  console.log('\n=== Async Signature Example ===\n');

  try {
    const algorithm = 'Dilithium3';
    console.log(`Using algorithm: ${algorithm}`);

    const sig = new Signature(algorithm);

    // Generate key pair asynchronously
    console.log('Generating key pair asynchronously...');
    const keyPair = await sig.generateKeypair();
    console.log('✓ Key pair generated');

    const message = Buffer.from('Async message signing test', 'utf8');

    // Sign asynchronously
    console.log('Signing message asynchronously...');
    const signature = await sig.sign(message, keyPair.secretKey);
    console.log('✓ Message signed');

    // Verify asynchronously
    console.log('Verifying signature asynchronously...');
    const isValid = await sig.verify(message, signature, keyPair.publicKey);
    console.log(`Signature valid: ${isValid ? '✓ YES' : '✗ NO'}`);

    if (isValid) {
      console.log('\n🎉 Async signature operation completed successfully!');
    }

  } catch (error) {
    console.error('Async error:', error.message);
  }
}

async function signWithNewKeyExample() {
  console.log('\n=== Sign with New Key Example ===\n');

  try {
    const algorithm = 'ML-DSA-44';
    console.log(`Using algorithm: ${algorithm}`);

    const sig = new Signature(algorithm);
    const message = Buffer.from('One-time signature with ephemeral key', 'utf8');

    // Sign with a new key pair (useful for one-time signatures)
    console.log('Signing with new ephemeral key...');
    const result = sig.signWithNewKeySync(message);

    console.log(`Generated signature (${result.signature.length} bytes)`);
    console.log(`Generated public key (${result.keyPair.publicKey.length} bytes)`);
    console.log('✓ Ephemeral key pair and signature created');

    // Verify the signature
    const isValid = sig.verifySync(message, result.signature, result.keyPair.publicKey);
    console.log(`Ephemeral signature valid: ${isValid ? '✓ YES' : '✗ NO'}`);

    if (isValid) {
      console.log('\n🎉 Ephemeral signature completed successfully!');
      console.log('Note: The secret key should be securely discarded after use.');
    }

  } catch (error) {
    console.error('Sign with new key error:', error.message);
  }
}

async function aigisSignatureExample() {
  console.log('\n=== Aigis-Sig High-Performance Example ===\n');

  try {
    const algorithm = 'Aigis-Sig-1';
    console.log(`Using algorithm: ${algorithm} (Proprietary high-performance with context support)`);

    const sig = new Signature(algorithm);
    const details = getSigDetails(algorithm);

    console.log(`Security level: ${details.claimedNistLevel}`);
    console.log(`Context support: ${details.supportsContextString}`);
    console.log(`Key sizes: PK=${details.publicKeyLength}, SK=${details.secretKeyLength}`);

    // Test basic functionality first
    console.log('\nTesting basic functionality...');
    const keyPair = sig.generateKeypairSync();
    const message = Buffer.from('Test message for Aigis-Sig', 'utf8');
    const signature = sig.signSync(message, keyPair.secretKey);
    const isValid = sig.verifySync(message, signature, keyPair.publicKey);

    console.log(`Basic signature verification: ${isValid ? '✓' : '❌'}`);

    if (!isValid) {
      console.log('❌ CRITICAL ISSUE: Aigis-Sig signature verification fails!');
      console.log('   This indicates a serious implementation bug that needs investigation.');
      return;
    }

    // Only run performance test if basic functionality works
    const iterations = 10; // Reduced iterations for testing
    console.log(`\nBenchmarking ${iterations} sign/verify operations...`);

    const context = Buffer.from('performance_test_context_2024', 'utf8');

    const start = process.hrtime.bigint();
    for (let i = 0; i < iterations; i++) {
      const signature = sig.signWithContextSync(message, context, keyPair.secretKey);
      const isValid = sig.verifyWithContextSync(message, signature, context, keyPair.publicKey);

      if (!isValid) {
        console.log(`❌ Verification failed on iteration ${i + 1}`);
        break;
      }
    }
    const end = process.hrtime.bigint();

    const totalTimeMs = Number(end - start) / 1000000;
    const avgTimeMs = totalTimeMs / iterations;
    const opsPerSec = 1000 / avgTimeMs;

    console.log(`Total time: ${totalTimeMs.toFixed(2)} ms`);
    console.log(`Average time per sign+verify: ${avgTimeMs.toFixed(2)} ms`);
    console.log(`Sign+verify operations per second: ${opsPerSec.toFixed(2)}`);

    console.log('\n🚀 Aigis-Sig high-performance signature completed!');

  } catch (error) {
    if (error.message.includes('not supported')) {
      console.log('⚠️  Aigis-Sig algorithms are not available in this build');
      console.log('   This is expected if using the reference implementation');
    } else {
      console.error('❌ Aigis-Sig IMPLEMENTATION ERROR:', error.message);
      console.log('   This is a serious bug in the native implementation that needs to be fixed.');
    }
  }
}

// Run all examples
async function main() {
  await basicSignatureExample();
  await contextStringExample();
  await asyncSignatureExample();
  await signWithNewKeyExample();
  await aigisSignatureExample();

  console.log('\n=== Signature examples completed ===');
}

if (require.main === module) {
  main().catch(console.error);
}

module.exports = {
  basicSignatureExample,
  contextStringExample,
  asyncSignatureExample,
  signWithNewKeyExample,
  aigisSignatureExample
};
