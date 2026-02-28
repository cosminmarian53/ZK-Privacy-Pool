import * as path from "path";
import { poseidon1, poseidon2 } from "poseidon-lite";
const snarkjs = require("snarkjs");

// BN254 base field modulus (P) - for negating G1 points
const BN254_P = BigInt("21888242871839275222246405745257275088696311157297823662689037894645226208583");
// BN254 scalar field modulus (Fr) - for reducing public inputs
const BN254_FR = BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617");

function to32BytesBE(val: bigint): Buffer {
  let hex = val.toString(16).padStart(64, '0');
  return Buffer.from(hex, 'hex');
}

function to32BytesLE(val: bigint): Buffer {
  const be = to32BytesBE(val);
  return Buffer.from(be.reverse());
}

async function run() {
  console.log("=========================================");
  console.log("  DEBUG: Full proof byte comparison");
  console.log("=========================================");

  // Generate a note (same as frontend)
  const nullifier = Buffer.alloc(31);
  const secret = Buffer.alloc(31);
  // Fill with deterministic values for reproducibility
  for (let i = 0; i < 31; i++) {
    nullifier[i] = (i * 7 + 3) & 0xff;
    secret[i] = (i * 11 + 5) & 0xff;
  }

  const nullifierBigInt = BigInt("0x" + nullifier.toString("hex"));
  const secretBigInt = BigInt("0x" + secret.toString("hex"));
  
  console.log("nullifierBigInt:", nullifierBigInt.toString());
  console.log("secretBigInt:", secretBigInt.toString());

  // Compute commitment via Poseidon
  const commitmentBigInt = poseidon2([nullifierBigInt, secretBigInt]);
  console.log("commitmentBigInt:", commitmentBigInt.toString());

  // Build Merkle tree (5 levels, index 0)
  const levels = 5;
  const pathElements: BigInt[] = [];
  const pathIndices: number[] = [];
  let currentHash = commitmentBigInt;
  let zeroValue = BigInt(0);

  for (let i = 0; i < levels; i++) {
    pathIndices.push(0);
    pathElements.push(zeroValue);
    currentHash = poseidon2([currentHash, zeroValue]);
    zeroValue = poseidon2([zeroValue, zeroValue]);
  }

  const root = currentHash;
  const nullifierHash = poseidon1([nullifierBigInt]);

  console.log("\nroot (BigInt):", root.toString());
  console.log("nullifierHash (BigInt):", nullifierHash.toString());

  // Public inputs for the circuit
  const recipientBigInt = BigInt("0x0B9EF24DBC3C6F3A9F3D0E5B7C1A2E4D6F8A0B1C2D3E4F5060708090A0B0C0D") % BN254_FR;
  const relayerBigInt = BigInt(0);
  const fee = BigInt(0);
  const refund = BigInt(0);

  const input = {
    root: root.toString(),
    nullifierHash: nullifierHash.toString(),
    recipient: recipientBigInt.toString(),
    relayer: relayerBigInt.toString(),
    fee: fee.toString(),
    refund: refund.toString(),
    nullifier: nullifierBigInt.toString(),
    secret: secretBigInt.toString(),
    pathElements: pathElements.map(p => p.toString()),
    pathIndices: pathIndices.map(i => i.toString())
  };

  // Generate proof
  const wasmPath = path.join("/Users/lavriccosmin/Downloads/Documents_local/proiecte/proiect-licenta-wallet/punkzk-vault/circuits/withdraw_js/withdraw.wasm");
  const zkeyPath = path.join("/Users/lavriccosmin/Downloads/Documents_local/proiecte/proiect-licenta-wallet/punkzk-vault/circuits/withdraw.zkey");

  console.log("\nGenerating proof...");
  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, wasmPath, zkeyPath);
  
  console.log("\n=== PUBLIC SIGNALS (from SnarkJS) ===");
  console.log("Order: root, nullifierHash, recipient, relayer, fee, refund");
  for (let i = 0; i < publicSignals.length; i++) {
    const val = BigInt(publicSignals[i]);
    const be = to32BytesBE(val);
    console.log(`  [${i}]: ${publicSignals[i]}`);
    console.log(`    BE hex: ${be.toString('hex')}`);
    console.log(`    BE bytes: [${Array.from(be).join(', ')}]`);
  }

  console.log("\n=== PROOF POINTS ===");
  
  // proof.pi_a
  console.log("\npi_a (G1):");
  const ax = BigInt(proof.pi_a[0]);
  const ay = BigInt(proof.pi_a[1]);
  console.log(`  x: ${ax.toString()}`);
  console.log(`  y: ${ay.toString()}`);
  console.log(`  x BE hex: ${to32BytesBE(ax).toString('hex')}`);
  console.log(`  y BE hex: ${to32BytesBE(ay).toString('hex')}`);
  
  // Negated A
  const negAy = ay === BigInt(0) ? BigInt(0) : BN254_P - ay;
  console.log(`  neg_y: ${negAy.toString()}`);
  console.log(`  neg_y BE hex: ${to32BytesBE(negAy).toString('hex')}`);

  // proof.pi_b
  console.log("\npi_b (G2):");
  console.log(`  SnarkJS format: [[x0, x1], [y0, y1]]`);
  console.log(`  x0: ${proof.pi_b[0][0]}`);
  console.log(`  x1: ${proof.pi_b[0][1]}`);
  console.log(`  y0: ${proof.pi_b[1][0]}`);
  console.log(`  y1: ${proof.pi_b[1][1]}`);
  
  // groth16-solana expects G2 in a specific order
  // Let me check what `alt_bn128` expects for G2 points
  // EIP-197 defines G2 encoding as: x_imaginary, x_real, y_imaginary, y_real (all BE)
  // SnarkJS pi_b format: [[x_real, x_imaginary], [y_real, y_imaginary]]
  // So: x0=x_real, x1=x_imaginary, y0=y_real, y1=y_imaginary
  // EIP-197 order: x1 (x_imag), x0 (x_real), y1 (y_imag), y0 (y_real)
  
  const bx0 = BigInt(proof.pi_b[0][0]); // x_real  
  const bx1 = BigInt(proof.pi_b[0][1]); // x_imaginary
  const by0 = BigInt(proof.pi_b[1][0]); // y_real
  const by1 = BigInt(proof.pi_b[1][1]); // y_imaginary
  
  console.log(`\n  EIP-197 order for alt_bn128: [x_imag, x_real, y_imag, y_real]`);
  console.log(`  = [x1, x0, y1, y0]`);
  console.log(`  x1 BE: ${to32BytesBE(bx1).toString('hex')}`);
  console.log(`  x0 BE: ${to32BytesBE(bx0).toString('hex')}`);
  console.log(`  y1 BE: ${to32BytesBE(by1).toString('hex')}`);
  console.log(`  y0 BE: ${to32BytesBE(by0).toString('hex')}`);
  
  // proof.pi_c
  console.log("\npi_c (G1):");
  const cx = BigInt(proof.pi_c[0]);
  const cy = BigInt(proof.pi_c[1]);
  console.log(`  x: ${cx.toString()}`);
  console.log(`  y: ${cy.toString()}`);

  // Now verify off-chain
  const vkeyPath = path.join("/Users/lavriccosmin/Downloads/Documents_local/proiecte/proiect-licenta-wallet/punkzk-vault/circuits/verification_key.json");
  const vKey = require(vkeyPath);
  const verified = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  console.log(`\n=== OFF-CHAIN VERIFY: ${verified ? "SUCCESS ✅" : "FAIL ❌"} ===`);

  // Now print what the root looks like in LE (how it's stored on-chain)
  console.log("\n=== ENDIANNESS CHECK ===");
  console.log(`root as BigInt: ${root.toString()}`);
  const rootBE = to32BytesBE(root);
  const rootLE = Buffer.from(rootBE).reverse();
  console.log(`root BE bytes: [${Array.from(rootBE).join(', ')}]`);
  console.log(`root LE bytes (on-chain storage): [${Array.from(rootLE).join(', ')}]`);
  console.log(`root LE reversed back to BE: [${Array.from(Buffer.from(rootLE).reverse()).join(', ')}]`);
}

run().then(() => process.exit(0)).catch(e => { console.error(e); process.exit(1); });
