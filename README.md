# PunkZK Vault (Solana Program)

The `punkzk-vault` is the core on-chain component of the PunkZ Wallet's Privacy Pool. It implements a non-custodial, Zero-Knowledge (ZK) mixer directly on the Solana blockchain.

## Overview

This Anchor program allows users to deposit SOL into a shared pool and withdraw it later to a completely different address, breaking the on-chain link between the source and destination addresses. It achieves this using **Groth16 zk-SNARKs**.

### Key Features

1. **ZKP Verification On-Chain**: Uses the `groth16-solana` crate to verify proofs directly within the Solana VM limit.
2. **Poseidon Hashing**: Leverages Solana's native `sol_poseidon` syscalls (`solana_poseidon` crate) for highly efficient, SNARK-friendly hashing of Merkle tree nodes and commitments.
3. **Incremental Merkle Tree**: Maintains an on-chain, append-only Merkle tree containing the hashes of all deposits (Commitments).
4. **Double-Spend Prevention**: Records Nullifier Hashes during withdrawal to ensure a deposit can only be spent once.

## Architecture

The program consists of the following modules:

- `lib.rs`: The main entrypoint containing the Anchor instructions (`initialize`, `deposit`, `withdraw`).
- `merkle_tree.rs`: Logic for inserting leaves into the tree and validating Merkle roots.
- `state.rs`: Defines the on-chain data structures (`TornadoInstance`, `MerkleTree`).
- `verifier.rs`: The Groth16 proof verification logic, loaded with the specific verification key for the `withdraw.circom` circuit.
- `error.rs`: Custom error codes.

## Flow

1. **Deposit**:
   - A user generates a random `nullifier` and `secret` off-chain.
   - They compute the `commitment` = `Poseidon(nullifier, secret)`.
   - They call the `deposit` instruction, sending SOL and the `commitment` to the program.
   - The program verifies the commitment doesn't exist, adds it to the Merkle tree, and recalculates the root.

2. **Withdraw**:
   - The user decides to withdraw. They generate a Groth16 proof off-chain using their `nullifier`, `secret`, the current Merkle `root`, and the sibling path of their commitment in the tree.
   - They compute the `nullifier_hash` = `Poseidon(nullifier)`.
   - They call the `withdraw` instruction with the proof, `root`, `nullifier_hash`, `recipient`, and optional `relayer` & `fee`.
   - The program:
     - Verifies the `nullifier_hash` hasn't been used.
     - Verifies the provided `root` is a known, recent root in the history.
     - Reconstructs the public inputs (handling endianness conversions).
     - Calls the Groth16 verifier.
     - If verified, releases the funds to the `recipient` and the fee to the `relayer`.

## Building

To build the program, simply run:

```bash
anchor build
```

The resulting optimized `.so` file will be placed in `target/deploy/punkzk_vault.so`.

## Testing

Ensure a local validator is running, then execute the integration tests:

```bash
anchor test
```

---

## Bachelor's Thesis Contex: Inspiration and Adaptations

This project was heavily inspired by the foundational concepts of privacy protocols like **Tornado Cash** (on Ethereum) and early Solana mixers like **Light Protocol**. However, several critical adaptations and custom engineering efforts were required to make this work seamlessly within a modern React/Vite wallet for a Bachelor's thesis:

1. **Circom to Solana VM Optimization**:
   Early iterations of privacy circuits used heavy cryptographic hashes (like SHA256 or Keccak) which are not feasible within Solana's strict Compute Unit (CU) limits per transaction. We had to completely migrate the hashing logic to use the **Poseidon Hash Function**, both inside the `withdraw.circom` circuit and natively within the Rust smart contract using `sol_poseidon` syscalls.

2. **Groth16 On-Chain Integration**:
   Instead of relying on off-chain verification nodes, we integrated the `groth16-solana` verifier directly into the Anchor smart contract. This required generating specialized Circom `.zkey` files and extracting a compatible Rust Verification Key (`vk_out.rs`) that the Solana VM could understand.

3. **The Endianness Bottleneck**:
   One of the major technical hurdles solved in this thesis was the serialization mismatch between JavaScript/WebAssembly (which often outputs Big-Endian buffers for cryptographic proofs) and the Solana Rust environment (which expects Little-Endian native arrays). We engineered custom byte-parsing utility functions on the frontend (`debug-proof.ts` and `snark-withdraw.ts`) to intercept, reverse, and correctly format 192 bytes of public inputs before sending the RPC request.

4. **Dynamic Merkle Tree Rebuilding**:
   Instead of forcing the user to store their entire tree history locally, we built a robust indexing system. When a user imports a "Secret Note," the wallet queries the Solana RPC for all historical `Deposit` transactions, parsing the transaction logs to rebuild the exact Merkle Tree state in real-time within the browser. This allows the wallet to remain lightweight and non-custodial while still generating valid Zero-Knowledge proofs.

5. **Security Hardening (Comparative Audit)**:
   A comparative analysis was performed against the Solana Foundation's `05-private-transfers` reference implementation, using the **Solana Foundation Security Checklist** (16 vulnerability categories). This resulted in 7 concrete improvements:
   - **Front-Running Prevention**: Added explicit recipient validation to prevent transaction interception attacks (the ZK proof itself binds the recipient, but an explicit pre-check was added as defense-in-depth).
   - **Vault Solvency Check**: Added an on-chain balance verification before processing any withdrawal, preventing underflow scenarios.
   - **Nullifier Capacity Guard**: Introduced `MAX_NULLIFIERS` constant to prevent unbounded account growth.
   - **Structured Event Emission**: Replaced `msg!()` logging with Anchor `#[event]` types (`DepositEvent`, `WithdrawEvent`) for indexer support.
   - **Checked Arithmetic**: Migrated all arithmetic to `checked_add`, `checked_sub`, `checked_pow` to prevent overflow.
   - **Transaction Approval Modal**: Implemented the W009 safety guardrail from the Solana Dev Skill — users must explicitly review and approve transaction details (amount, cluster, recipient, fee payer) before any deposit or withdrawal is signed.

   The full audit report is available in [`audit-report.md`](../audit-report.md).

