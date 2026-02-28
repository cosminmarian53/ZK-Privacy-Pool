use crate::error::TornadoError;
use anchor_lang::prelude::*;

/// Check if a commitment exists in the commitments array
pub fn commitment_exists(commitments: &[[u8; 32]], commitment: &[u8; 32]) -> bool {
    commitments.iter().any(|c| c == commitment)
}

/// Check if a nullifier hash exists in the nullifier_hashes array
pub fn nullifier_hash_exists(nullifier_hashes: &[[u8; 32]], nullifier_hash: &[u8; 32]) -> bool {
    nullifier_hashes.iter().any(|n| n == nullifier_hash)
}

/// Add a commitment to the commitments array
pub fn add_commitment(commitments: &mut Vec<[u8; 32]>, commitment: &[u8; 32]) -> Result<()> {
    if commitment_exists(commitments, commitment) {
        return err!(TornadoError::CommitmentAlreadyExists);
    }
    commitments.push(*commitment);
    Ok(())
}

/// Add a nullifier hash to the nullifier_hashes array
pub fn add_nullifier_hash(
    nullifier_hashes: &mut Vec<[u8; 32]>,
    nullifier_hash: &[u8; 32],
) -> Result<()> {
    if nullifier_hash_exists(nullifier_hashes, nullifier_hash) {
        return err!(TornadoError::NullifierAlreadySpent);
    }
    nullifier_hashes.push(*nullifier_hash);
    Ok(())
}
