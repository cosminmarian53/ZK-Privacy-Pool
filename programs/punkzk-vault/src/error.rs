use anchor_lang::prelude::*;

#[error_code]
pub enum TornadoError {
    #[msg("Invalid instruction data")]
    InvalidInstructionData,

    #[msg("Invalid account data")]
    InvalidAccountData,

    #[msg("Account not initialized")]
    AccountNotInitialized,

    #[msg("Account already initialized")]
    AccountAlreadyInitialized,

    #[msg("Invalid Merkle tree state")]
    InvalidMerkleTreeState,

    #[msg("Merkle tree is full")]
    MerkleTreeFull,

    #[msg("Invalid commitment")]
    InvalidCommitment,

    #[msg("Commitment already exists")]
    CommitmentAlreadyExists,

    #[msg("Invalid nullifier hash")]
    InvalidNullifierHash,

    #[msg("Nullifier already spent")]
    NullifierAlreadySpent,

    #[msg("Invalid Merkle root")]
    InvalidMerkleRoot,

    #[msg("Invalid proof")]
    InvalidProof,

    #[msg("Invalid fee")]
    InvalidFee,

    #[msg("Invalid recipient")]
    InvalidRecipient,

    #[msg("Invalid relayer")]
    InvalidRelayer,

    #[msg("Invalid amount")]
    InvalidAmount,

    #[msg("Insufficient funds")]
    InsufficientFunds,

    #[msg("Recipient account does not match proof public input")]
    RecipientMismatch,

    #[msg("Insufficient vault balance for withdrawal")]
    InsufficientVaultBalance,

    #[msg("Nullifier set is full — maximum capacity reached")]
    NullifierSetFull,

    #[msg("Arithmetic overflow")]
    ArithmeticOverflow,
}