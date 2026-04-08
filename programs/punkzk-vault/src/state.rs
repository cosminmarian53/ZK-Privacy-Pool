//! State types for the Tornado Cash Privacy Solution

use anchor_lang::prelude::*;

/// Maximum number of roots to store in history
pub const ROOT_HISTORY_SIZE: usize = 30;

/// Maximum number of nullifiers before the pool is considered full
pub const MAX_NULLIFIERS: usize = 32; // 2^5 = tree height 5

/// Tornado instance state
#[account]
pub struct TornadoInstance {
    /// Is the instance initialized
    pub is_initialized: bool,
    /// The denomination amount for this instance
    pub denomination: u64,
    /// The height of the Merkle tree
    pub merkle_tree_height: u8,
    /// The Merkle tree account
    pub merkle_tree: Pubkey,
    /// The verifier account
    pub verifier: Pubkey,
}

impl TornadoInstance {
    pub const LEN: usize = 8 + 1 + 8 + 1 + 32 + 32; // 8 byte discriminator
}

/// Merkle tree state
#[account]
pub struct MerkleTree {
    /// Is the tree initialized
    pub is_initialized: bool,
    /// The height of the tree
    pub height: u8,
    /// The current index in the tree
    pub current_index: u32,
    /// The next index to insert
    pub next_index: u32,
    /// The current root index
    pub current_root_index: u8,
    /// The roots history
    pub roots: [[u8; 32]; ROOT_HISTORY_SIZE],
    /// The filled subtrees
    pub filled_subtrees: Vec<[u8; 32]>,
    /// The nullifier hashes that have been used
    pub nullifier_hashes: Vec<[u8; 32]>,
    /// The commitments that have been used
    pub commitments: Vec<[u8; 32]>,
}

impl MerkleTree {
    /// Calculate the size of the Merkle tree account based on the height
    pub fn get_account_size(height: u8) -> usize {
        // 8 byte discriminator
        // Base size + filled_subtrees + nullifier_hashes + commitments
        // We allocate space for 2^height nullifiers and commitments
        let max_leaves = 2u32.pow(height as u32);
        8 + 1 + 1 + 4 + 4 + 1 + (ROOT_HISTORY_SIZE * 32) + (4 + (height as usize * 32)) + (4 + (max_leaves as usize * 32)) + (4 + (max_leaves as usize * 32))
    }
}