//! Merkle tree implementation for the Tornado Cash Privacy Solution

use crate::{error::TornadoError, state::ROOT_HISTORY_SIZE};
use anchor_lang::prelude::*;

/// Field size for BN254 curve (stored in little-endian byte order)
pub const FIELD_SIZE: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xf4, 0x5a, 0x10, 0x51, 0x0b, 0xb1, 0x36, 0xc3, 0x46, 0x54, 0xbe, 0x73,
    0x30, 0x4b, 0x1b, 0xb4, 0x66, 0x12, 0x5d, 0xb8, 0x29, 0xa0, 0x31, 0xe1, 0x72, 0x4e, 0x64, 0x30,
];

/// Zero value for the Merkle tree (0, in LE)
pub const ZERO_VALUE: [u8; 32] = [0u8; 32];

/// Computes the hash of two leaves in the Merkle tree using Poseidon(2)
pub fn hash_left_right(left: &[u8; 32], right: &[u8; 32]) -> Result<[u8; 32]> {
    use solana_poseidon::{hashv, Endianness, Parameters};

    let hash = hashv(
        Parameters::Bn254X5,
        Endianness::LittleEndian,
        &[left, right],
    )
    .map_err(|_| crate::error::TornadoError::ArithmeticOverflow)?;

    let mut result = [0u8; 32];
    let bytes = hash.to_bytes();
    result.copy_from_slice(&bytes[..32]);

    Ok(result)
}

/// Get the zero value at a specific level in the Merkle tree
pub fn get_zero_value(level: usize) -> [u8; 32] {
    if level == 0 {
        return ZERO_VALUE;
    }

    // Pre-computed zero values for levels 1-31 (in little-endian byte order)
    // These would be computed using hash_left_right(zeros(i-1), zeros(i-1))
    match level {
        1 => [
            0x64, 0x48, 0xb6, 0x46, 0x84, 0xee, 0x39, 0xa8, 0x23, 0xd5, 0xfe, 0x5f, 0xd5, 0x24,
            0x31, 0xdc, 0x81, 0xe4, 0x81, 0x7b, 0xf2, 0xc3, 0xea, 0x3c, 0xab, 0x9e, 0x23, 0x9e,
            0xfb, 0xf5, 0x98, 0x20,
        ],
        2 => [
            0xe1, 0xf1, 0xb1, 0x60, 0x44, 0x77, 0xa4, 0x67, 0xf0, 0x8d, 0xc6, 0x9d, 0xcb, 0x44,
            0x1a, 0x26, 0xec, 0xa7, 0x84, 0xf5, 0x6f, 0x1a, 0x30, 0xdf, 0x63, 0x22, 0xb1, 0xcd,
            0x3d, 0x67, 0x69, 0x10,
        ],
        3 => [
            0x38, 0xd2, 0x56, 0xb8, 0xb2, 0x7e, 0xd5, 0x28, 0xd5, 0x1d, 0x37, 0x50, 0xea, 0x6e,
            0x7c, 0x46, 0x06, 0x21, 0xf7, 0x50, 0x8d, 0x75, 0x3d, 0x2e, 0xaf, 0xe2, 0x7e, 0x53,
            0x31, 0x33, 0xf4, 0x18,
        ],
        4 => [
            0x2a, 0x95, 0xbc, 0x9d, 0x55, 0x97, 0xac, 0xca, 0x65, 0x82, 0x56, 0x1a, 0x57, 0x28,
            0xb7, 0xf1, 0x45, 0x23, 0xa5, 0x3b, 0xe9, 0xff, 0x20, 0x63, 0xd3, 0xb0, 0x17, 0xcb,
            0x37, 0xd8, 0xf9, 0x07,
        ],
        5 => [
            0x55, 0x3f, 0x18, 0x39, 0x16, 0xec, 0x5c, 0x7b, 0x4d, 0xad, 0xb2, 0x94, 0x8c, 0xc5,
            0x99, 0xa6, 0x07, 0x29, 0xf3, 0x5d, 0x4c, 0x1f, 0x63, 0xc9, 0xf5, 0xb3, 0x46, 0x87,
            0x5e, 0xcf, 0x94, 0x2b,
        ],
        // Add more levels as needed
        _ => {
            msg!(
                "Warning: Zero value for level {} not pre-computed, using level 0",
                level
            );
            ZERO_VALUE
        }
    }
}

/// Insert a leaf into the Merkle tree
pub fn insert_leaf(leaf: &[u8; 32], tree: &mut crate::state::MerkleTree) -> Result<u32> {
    // Check if the tree is full
    if tree.next_index >= 2u32.checked_pow(tree.height as u32)
        .ok_or(crate::error::TornadoError::ArithmeticOverflow)? {
        return err!(TornadoError::MerkleTreeFull);
    }

    let mut current_idx = tree.next_index;
    let mut current_level_hash = *leaf;

    // Update the tree
    for i in 0..tree.height as usize {
        let left: [u8; 32];
        let right: [u8; 32];

        if current_idx % 2 == 0 {
            left = current_level_hash;
            right = get_zero_value(i);
            tree.filled_subtrees[i] = current_level_hash;
        } else {
            left = tree.filled_subtrees[i];
            right = current_level_hash;
        }

        current_level_hash = hash_left_right(&left, &right)?;
        current_idx /= 2;
    }

    // Update the root
    let new_root_index = (tree.current_root_index as usize + 1) % ROOT_HISTORY_SIZE;
    tree.current_root_index = new_root_index as u8;
    tree.roots[new_root_index] = current_level_hash;

    let idx = tree.next_index;
    Ok(idx)
}

/// Check if a root is in the root history
pub fn is_known_root(
    root: &[u8; 32],
    roots: &[[u8; 32]; ROOT_HISTORY_SIZE],
    current_root_index: u8,
) -> bool {
    // Check if the root is zero
    if root.iter().all(|&x| x == 0) {
        return false;
    }

    let mut i = current_root_index as usize;
    loop {
        if root == &roots[i] {
            return true;
        }

        if i == 0 {
            i = ROOT_HISTORY_SIZE - 1;
        } else {
            i -= 1;
        }

        if i == current_root_index as usize {
            break;
        }
    }

    false
}

/// Get the last root
///
/// # Arguments
///
/// * `roots` - The roots history
/// * `current_root_index` - The current root index
///
/// # Returns
///
/// Returns the last root
pub fn get_last_root(roots: &[[u8; 32]; ROOT_HISTORY_SIZE], current_root_index: u8) -> [u8; 32] {
    roots[current_root_index as usize]
}

/*
#[cfg(test)]
mod tests {
    use super::*;
    use solana_program::program_error::ProgramError;

    #[test]
    fn test_hash_left_right() {
        // Test with valid inputs
        let left = [1u8; 32];
        let right = [2u8; 32];
        let result = hash_left_right(&left, &right).unwrap();

        // Ensure result is not zero and is within field
        assert!(!result.iter().all(|&x| x == 0));
        assert!(is_within_field(&result));

        // Test with inputs at field boundary
        let boundary = FIELD_SIZE;
        let result = hash_left_right(&boundary, &right);
        assert!(result.is_err());

        // Test with zero values
        let zero = [0u8; 32];
        let result = hash_left_right(&zero, &zero).unwrap();
        assert!(is_within_field(&result));

        // Test determinism
        let result2 = hash_left_right(&left, &right).unwrap();
        assert_eq!(result, result2);

        // Test different inputs produce different outputs
        let left2 = [3u8; 32];
        let result3 = hash_left_right(&left2, &right).unwrap();
        assert!(result != result3);
    }

    #[test]
    fn test_is_within_field() {
        // Test with value below field size
        let below = [0u8; 32];
        assert!(is_within_field(&below));

        // Test with value equal to field size
        let equal = FIELD_SIZE;
        assert!(is_within_field(&equal));

        // Test with value above field size
        let mut above = FIELD_SIZE;
        above[31] += 1;
        assert!(!is_within_field(&above));
    }

    #[test]
    fn test_mod_field_size() {
        // Test with value below field size
        let below = [1u8; 32];
        let result = mod_field_size(&below);
        assert_eq!(result, below);

        // Test with value above field size
        let mut above = FIELD_SIZE;
        above[31] += 10;
        let result = mod_field_size(&above);
        assert!(is_within_field(&result));
        assert!(result != above);
    }

    #[test]
    fn test_get_zero_value() {
        // Test level 0
        let level0 = get_zero_value(0);
        assert_eq!(level0, ZERO_VALUE);

        // Test level 1
        let level1 = get_zero_value(1);
        assert!(level1 != ZERO_VALUE);

        // Test level 2
        let level2 = get_zero_value(2);
        assert!(level2 != level1);

        // Test high level (should default to level 0)
        let high_level = get_zero_value(100);
        assert_eq!(high_level, ZERO_VALUE);
    }

    #[test]
    fn test_insert_leaf() {
        // Create a test Merkle tree
        let height = 3;
        let mut filled_subtrees = vec![[0u8; 32]; height as usize];
        let mut roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
        let mut current_root_index = 0;

        // Insert first leaf
        let leaf1 = [1u8; 32];
        let result = insert_leaf(
            &leaf1,
            0,
            0,
            height,
            &mut filled_subtrees,
            &mut roots,
            &mut current_root_index,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);
        assert_eq!(current_root_index, 1);

        // Insert second leaf
        let leaf2 = [2u8; 32];
        let result = insert_leaf(
            &leaf2,
            0,
            1,
            height,
            &mut filled_subtrees,
            &mut roots,
            &mut current_root_index,
        );
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);
        assert_eq!(current_root_index, 2);

        // Try to insert when tree is full
        let result = insert_leaf(
            &[3u8; 32],
            0,
            8, // 2^3 = 8, so tree is full
            height,
            &mut filled_subtrees,
            &mut roots,
            &mut current_root_index,
        );
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            ProgramError::Custom(4).to_string() // MerkleTreeFull error
        );
    }

    #[test]
    fn test_is_known_root() {
        // Create a test root history
        let mut roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
        let root1 = [1u8; 32];
        let root2 = [2u8; 32];

        roots[0] = root1;
        roots[1] = root2;

        let current_root_index = 1;

        // Test with known root
        assert!(is_known_root(&root1, &roots, current_root_index));
        assert!(is_known_root(&root2, &roots, current_root_index));

        // Test with unknown root
        let unknown_root = [3u8; 32];
        assert!(!is_known_root(&unknown_root, &roots, current_root_index));

        // Test with zero root
        let zero_root = [0u8; 32];
        assert!(!is_known_root(&zero_root, &roots, current_root_index));
    }

    #[test]
    fn test_get_last_root() {
        // Create a test root history
        let mut roots = [[0u8; 32]; ROOT_HISTORY_SIZE];
        let root1 = [1u8; 32];
        let root2 = [2u8; 32];

        roots[0] = root1;
        roots[1] = root2;

        // Test with current_root_index = 0
        assert_eq!(get_last_root(&roots, 0), root1);

        // Test with current_root_index = 1
        assert_eq!(get_last_root(&roots, 1), root2);
    }
}
*/
