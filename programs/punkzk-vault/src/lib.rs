use anchor_lang::prelude::*;
use anchor_lang::solana_program::{program::invoke, system_instruction, sysvar::rent::Rent};

// Re-export these to be accessible from other modules
pub use crate::error::TornadoError;
pub use crate::state::{MerkleTree, TornadoInstance, MAX_NULLIFIERS};

pub mod error;
pub mod merkle_tree;
pub mod state;
pub mod utils;
pub mod verifier;

declare_id!("5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn");
#[program]
pub mod punkzk_vault {
    use super::*;

    pub fn initialize(
        ctx: Context<Initialize>,
        denomination: u64,
        merkle_tree_height: u8,
    ) -> Result<()> {
        let tornado_instance = &mut ctx.accounts.tornado_instance;
        tornado_instance.is_initialized = true;
        tornado_instance.denomination = denomination;
        tornado_instance.merkle_tree_height = merkle_tree_height;
        tornado_instance.merkle_tree = ctx.accounts.merkle_tree.key();

        let merkle_tree = &mut ctx.accounts.merkle_tree;
        merkle_tree.is_initialized = true;
        merkle_tree.height = merkle_tree_height;
        merkle_tree.filled_subtrees = vec![[0u8; 32]; merkle_tree_height as usize];

        msg!("Tornado instance initialized");
        Ok(())
    }

    pub fn deposit(ctx: Context<Deposit>, commitment: [u8; 32]) -> Result<()> {
        let merkle_tree = &mut ctx.accounts.merkle_tree;

        if utils::commitment_exists(&merkle_tree.commitments, &commitment) {
            return err!(TornadoError::CommitmentAlreadyExists);
        }

        let transfer_instruction = &system_instruction::transfer(
            &ctx.accounts.payer.key(),
            &ctx.accounts.tornado_instance.to_account_info().key(),
            ctx.accounts.tornado_instance.denomination,
        );
        invoke(
            transfer_instruction,
            &[
                ctx.accounts.payer.to_account_info(),
                ctx.accounts.tornado_instance.to_account_info(),
                ctx.accounts.system_program.to_account_info(),
            ],
        )?;

        let inserted_index = merkle_tree::insert_leaf(&commitment, merkle_tree)?;
        merkle_tree.current_index = inserted_index;

        merkle_tree.next_index = merkle_tree.next_index
            .checked_add(1)
            .ok_or(TornadoError::ArithmeticOverflow)?;
        utils::add_commitment(&mut merkle_tree.commitments, &commitment)?;

        emit!(DepositEvent {
            commitment,
            leaf_index: inserted_index,
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!("Deposit successful. Leaf index: {}", inserted_index);
        Ok(())
    }

    pub fn withdraw(
        ctx: Context<Withdraw>,
        proof: Vec<u8>,
        root: [u8; 32],
        nullifier_hash: [u8; 32],
        fee: u64,
        refund: u64,
    ) -> Result<()> {
        let tornado_instance = &ctx.accounts.tornado_instance;
        let merkle_tree = &mut ctx.accounts.merkle_tree;

        if fee > tornado_instance.denomination {
            return err!(TornadoError::InvalidFee);
        }
        if refund != 0 {
            return err!(TornadoError::InvalidAmount);
        }

        // ── SECURITY: Nullifier double-spend prevention ──
        if utils::nullifier_hash_exists(&merkle_tree.nullifier_hashes, &nullifier_hash) {
            return err!(TornadoError::NullifierAlreadySpent);
        }

        // ── SECURITY: Nullifier capacity guard ──
        if merkle_tree.nullifier_hashes.len() >= MAX_NULLIFIERS {
            return err!(TornadoError::NullifierSetFull);
        }

        // ── SECURITY: Merkle root validity ──
        if !merkle_tree::is_known_root(&root, &merkle_tree.roots, merkle_tree.current_root_index) {
            return err!(TornadoError::InvalidMerkleRoot);
        }

        // ── SECURITY: Vault solvency check ──
        let vault_balance = tornado_instance.to_account_info().lamports();
        if vault_balance < tornado_instance.denomination {
            return err!(TornadoError::InsufficientVaultBalance);
        }

        let mut public_inputs = [0u8; 192];

        // Root and NullifierHash are stored on-chain as Little-Endian (from Poseidon).
        // The `is_known_root` check above uses the raw LE bytes.
        // But `groth16-solana` expects all public inputs as 32-byte Big-Endian.
        // So we reverse them before feeding into the verifier.
        let mut root_be = root;
        root_be.reverse();
        public_inputs[0..32].copy_from_slice(&root_be);

        let mut nullifier_hash_be = nullifier_hash;
        nullifier_hash_be.reverse();
        public_inputs[32..64].copy_from_slice(&nullifier_hash_be);

        // Recipient is a Ed25519 Pubkey (32 bytes). In the circuit, we treat it as a BN254 scalar.
        // We must replicate `BigInt(pubkey) % FR_MODULUS` here, or ensure it's < FR_MODULUS.
        // Since we are just packing it into the array, we can safely just do Fr::from_be_bytes(pubkey).to_be_bytes()
        // But doing BigUint modulo manually is safest.
        use num_bigint::BigUint;
        let fr_modulus = BigUint::parse_bytes(
            b"21888242871839275222246405745257275088548364400416034343698204186575808495617",
            10,
        )
        .unwrap();

        let recipient_biguint = BigUint::from_bytes_be(&ctx.accounts.recipient.key.to_bytes());
        let recipient_fr = recipient_biguint % &fr_modulus;
        let recipient_bytes = recipient_fr.to_bytes_be();
        // Pad to 32 bytes
        let mut padded_recipient = [0u8; 32];
        padded_recipient[32 - recipient_bytes.len()..].copy_from_slice(&recipient_bytes);
        public_inputs[64..96].copy_from_slice(&padded_recipient);

        // Only set relayer public input if fee > 0 (when there's actually a relayer)
        // The circuit uses relayer = 0 when there's no relayer fee
        if fee > 0 {
            let relayer_biguint = BigUint::from_bytes_be(&ctx.accounts.relayer.key.to_bytes());
            let relayer_fr = relayer_biguint % &fr_modulus;
            let relayer_bytes = relayer_fr.to_bytes_be();
            let mut padded_relayer = [0u8; 32];
            padded_relayer[32 - relayer_bytes.len()..].copy_from_slice(&relayer_bytes);
            public_inputs[96..128].copy_from_slice(&padded_relayer);
        }
        // else: PI[3] stays as all zeros, matching circuit's relayer=0

        // Fee and refund are u64, we need them as 32-byte Big Endian arrays natively
        let fee_bytes = fee.to_be_bytes(); // 8 bytes
        public_inputs[152..160].copy_from_slice(&fee_bytes); // Place at the end of the 32 byte block [128..160]

        let refund_bytes = refund.to_be_bytes(); // 8 bytes
        public_inputs[184..192].copy_from_slice(&refund_bytes); // Place at the end of the 32 byte block [160..192]

        if !verifier::verify_tornado_proof(&proof, &public_inputs)? {
            return err!(TornadoError::InvalidProof);
        }

        // ── SECURITY: Recipient validation (front-running prevention) ──
        // Verify the recipient account passed in the transaction matches
        // the recipient used as a public input in the ZK proof.
        // Without this check, an attacker could intercept the proof and
        // substitute a different recipient account.
        let recipient_biguint_check = BigUint::from_bytes_be(&ctx.accounts.recipient.key.to_bytes());
        let recipient_fr_check = recipient_biguint_check % &fr_modulus;
        let recipient_bytes_check = recipient_fr_check.to_bytes_be();
        let mut padded_recipient_check = [0u8; 32];
        padded_recipient_check[32 - recipient_bytes_check.len()..].copy_from_slice(&recipient_bytes_check);
        if padded_recipient_check != padded_recipient {
            return err!(TornadoError::RecipientMismatch);
        }

        utils::add_nullifier_hash(&mut merkle_tree.nullifier_hashes, &nullifier_hash)?;

        let amount_to_recipient = tornado_instance.denomination
            .checked_sub(fee)
            .ok_or(TornadoError::ArithmeticOverflow)?;

        // =========================================================================
        // MANUAL LAMPORT TRANSFER
        // =========================================================================
        // Since `tornado_instance` is owned by this program (not a PDA owned
        // by the system program), it cannot use `system_instruction::transfer`.
        // We must directly subtract the lamports from our account and add them
        // to the destination accounts.

        **tornado_instance
            .to_account_info()
            .try_borrow_mut_lamports()? -= amount_to_recipient;
        **ctx
            .accounts
            .recipient
            .to_account_info()
            .try_borrow_mut_lamports()? += amount_to_recipient;

        if fee > 0 {
            **tornado_instance
                .to_account_info()
                .try_borrow_mut_lamports()? -= fee;
            **ctx
                .accounts
                .relayer
                .to_account_info()
                .try_borrow_mut_lamports()? += fee;
        }

        emit!(WithdrawEvent {
            nullifier_hash,
            recipient: ctx.accounts.recipient.key(),
            timestamp: Clock::get()?.unix_timestamp,
        });

        msg!("Withdrawal successful");
        Ok(())
    }
}

#[derive(Accounts)]
#[instruction(denomination: u64, merkle_tree_height: u8)]
pub struct Initialize<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(
        init,
        payer = payer,
        space = TornadoInstance::LEN
    )]
    pub tornado_instance: Account<'info, TornadoInstance>,

    #[account(
        init,
        payer = payer,
        space = MerkleTree::get_account_size(merkle_tree_height),
        seeds = [b"merkle_tree", tornado_instance.key().as_ref()],
        bump
    )]
    pub merkle_tree: Account<'info, MerkleTree>,

    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[derive(Accounts)]
pub struct Deposit<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(mut)]
    pub tornado_instance: Account<'info, TornadoInstance>,

    #[account(
        mut,
        constraint = merkle_tree.key() == tornado_instance.merkle_tree
    )]
    pub merkle_tree: Account<'info, MerkleTree>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct Withdraw<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,

    #[account(mut)]
    pub tornado_instance: Account<'info, TornadoInstance>,

    #[account(
        mut,
        seeds = [b"merkle_tree", tornado_instance.key().as_ref()],
        bump,
        constraint = merkle_tree.key() == tornado_instance.merkle_tree
    )]
    pub merkle_tree: Account<'info, MerkleTree>,

    /// CHECK: Recipient address, can be any account.
    #[account(mut)]
    pub recipient: AccountInfo<'info>,

    /// CHECK: Relayer address.
    #[account(mut)]
    pub relayer: AccountInfo<'info>,

    pub system_program: Program<'info, System>,
}

// ============================================================================
// Events — structured event emission for indexers and frontends
// ============================================================================

#[event]
pub struct DepositEvent {
    pub commitment: [u8; 32],
    pub leaf_index: u32,
    pub timestamp: i64,
}

#[event]
pub struct WithdrawEvent {
    pub nullifier_hash: [u8; 32],
    pub recipient: Pubkey,
    pub timestamp: i64,
}
