import * as fs from "fs";
import * as path from "path";
import { keccak_256 } from "@noble/hashes/sha3";
// We need poseidon-lite to generate the initial commitment exactly as the circuit does
import { poseidon1, poseidon2 } from "poseidon-lite";
const snarkjs = require("snarkjs");

/**
 * Generate a cryptographically secure random 32-byte Buffer.
 */
function randomBytes(length = 32): Buffer {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Buffer.from(bytes);
}

/**
 * Generate a new Note using Poseidon hashing.
 * In a real frontend this replaces the Keccak256 implementation.
 */
function generateNotePoseidon() {
  const nullifier = randomBytes(31); // 31 bytes to stay safely within BN254 scalar field
  const secret = randomBytes(31);

  // BigInt representations for Poseidon
  const nullifierBigInt = BigInt("0x" + nullifier.toString("hex"));
  const secretBigInt = BigInt("0x" + secret.toString("hex"));

  // Compute Commitment = Poseidon(nullifier, secret)
  const commitmentBigInt = poseidon2([nullifierBigInt, secretBigInt]);
  
  // Format the note
  const note = `punkz-vault-note-v2:${nullifier.toString("hex")}:${secret.toString("hex")}`;
  
  return {
    note,
    nullifierBigInt,
    secretBigInt,
    commitmentBigInt
  };
}

async function run() {
  console.log("==========================================");
  console.log("🔥 PUNKZ VAULT - REAL ZK PROVING DEMO 🔥");
  console.log("==========================================");

  // 1. Generate a brand new note
  console.log("\n[1] Generating a new Poseidon-based secret note...");
  const { note, nullifierBigInt, secretBigInt, commitmentBigInt } = generateNotePoseidon();
  console.log(`Note string: ${note}`);
  console.log(`Commitment : ${commitmentBigInt.toString()}`);

  // 2. Simulate the Merkle Tree (Client Side)
  // For this local off-chain verifier demo, we will simulate the tree containing our single leaf.
  console.log("\n[2] Building minimal local Merkle tree (5 levels)...");
  const levels = 5;
  const pathElements: BigInt[] = [];
  const pathIndices: number[] = [];

  let currentHash = commitmentBigInt;
  let zeroValue = BigInt(0); // Level 0 default zero

  for (let i = 0; i < levels; i++) {
    // We are the first leaf (index 0). So we are always the LEFT node.
    // The RIGHT node is the empty zero tree value for that level.
    pathIndices.push(0);
    pathElements.push(zeroValue);

    // Hash the current level to get the next level
    currentHash = poseidon2([currentHash, zeroValue]);
    // The next level's zero value is Hash(zero, zero)
    zeroValue = poseidon2([zeroValue, zeroValue]);
  }
  
  const root = currentHash;
  const nullifierHash = poseidon1([nullifierBigInt]);

  console.log(`Calculated Merkle Root: ${root.toString()}`);
  console.log(`Calculated Nullifier Hash: ${nullifierHash.toString()}`);

  // 3. Prepare ZK Public Inputs
  // Recipient, relayer, fee, refund
  const recipient = BigInt("0x" + Buffer.from("D1kWi3NTCwZU4V9x9eAsJRYLa3tLZLsx74JriNuoYUb4").toString("hex")) % BigInt("21888242871839275222246405745257275088548364400416034343698204186575808495617"); // Fits in field
  const relayer = BigInt(0);
  const fee = BigInt(0);
  const refund = BigInt(0);

  const input = {
    root: root.toString(),
    nullifierHash: nullifierHash.toString(),
    recipient: recipient.toString(),
    relayer: relayer.toString(),
    fee: fee.toString(),
    refund: refund.toString(),
    nullifier: nullifierBigInt.toString(),
    secret: secretBigInt.toString(),
    pathElements: pathElements.map(p => p.toString()),
    pathIndices: pathIndices.map(i => i.toString())
  };

  // 4. Generate the Groth16 Proof
  console.log("\n[3] Generating Groth16 Proof (SNARK) via Wasm/ZKey...");
  console.time("Proving Time");
  
  const wasmPath = path.join(__dirname, "circuits", "withdraw_js", "withdraw.wasm");
  const zkeyPath = path.join(__dirname, "circuits", "withdraw.zkey");
  const vkeyPath = path.join(__dirname, "circuits", "verification_key.json");

  let proof, publicSignals;
  try {
    const result = await snarkjs.groth16.fullProve(input, wasmPath, zkeyPath);
    proof = result.proof;
    publicSignals = result.publicSignals;
    console.timeEnd("Proving Time");
    console.log(`✅ Cryptographic Proof Generated Successfully!`);
  } catch (error) {
    console.error("❌ Proving failed:", error);
    return;
  }

  // 5. Verify the proof off-chain
  console.log("\n[4] Verifying the proof locally against vkey.json...");
  const vKey = JSON.parse(fs.readFileSync(vkeyPath, "utf-8"));
  
  const verified = await snarkjs.groth16.verify(vKey, publicSignals, proof);
  if (verified) {
    console.log("✅ VERIFICATION SUCCESSFUL: The proof is mathematically sound!");
    console.log("This proves the secret note belongs to the Merkle tree without revealing it.");
    console.log("\n-> Next Step: Send this proof on-chain to withdraw properly!");
  } else {
    console.log("❌ VERIFICATION FAILED: Invalid proof!");
  }
}

run().then(() => process.exit(0)).catch(console.error);
