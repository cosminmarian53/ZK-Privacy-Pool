pragma circom 2.0.0;

include "node_modules/circomlib/circuits/poseidon.circom";
include "merkleTree.circom";

// Computes Poseidon(nullifier, secret)
template CommitmentHasher() {
    signal input nullifier;
    signal input secret;
    signal output commitment;
    signal output nullifierHash;

    component commitmentHasher = Poseidon(2);
    commitmentHasher.inputs[0] <== nullifier;
    commitmentHasher.inputs[1] <== secret;
    commitment <== commitmentHasher.out;

    component nullifierHasher = Poseidon(1);
    nullifierHasher.inputs[0] <== nullifier;
    nullifierHash <== nullifierHasher.out;
}

// Verifies that commitment that corresponds to given secret and nullifier is included in the merkle tree of deposits
template Withdraw(levels) {
    signal input root;
    signal input nullifierHash;
    signal input recipient; // not taking part in any hashes functionally, but bound to the proof
    signal input relayer;  // not taking part in any hashes functionally, but bound to the proof
    signal input fee;      // not taking part in any hashes functionally, but bound to the proof
    signal input refund;   // not taking part in any hashes functionally, but bound to the proof

    // Private inputs
    signal input nullifier;
    signal input secret;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    // 1. Verify Commitment and Nullifier Hash
    component hasher = CommitmentHasher();
    hasher.nullifier <== nullifier;
    hasher.secret <== secret;
    hasher.nullifierHash === nullifierHash;

    // 2. Verify Merkle Path
    component tree = MerkleTreeChecker(levels);
    tree.leaf <== hasher.commitment;
    tree.root <== root;
    for (var i = 0; i < levels; i++) {
        tree.pathElements[i] <== pathElements[i];
        tree.pathIndices[i] <== pathIndices[i];
    }

    // 3. Add hidden signals to make sure that tampering with recipient or fee will invalidate the snark proof
    // We bind these inputs securely by squaring them so the constraint system includes them.
    signal recipientSquare;
    signal feeSquare;
    signal relayerSquare;
    signal refundSquare;
    
    recipientSquare <== recipient * recipient;
    feeSquare <== fee * fee;
    relayerSquare <== relayer * relayer;
    refundSquare <== refund * refund;
}

// Create custom main component.
// The tree height in the smart contract `Initialize` is set to 5.
component main {public [root, nullifierHash, recipient, relayer, fee, refund]} = Withdraw(5);
