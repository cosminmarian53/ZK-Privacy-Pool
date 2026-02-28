use std::str::FromStr;

use anchor_client::{
    solana_sdk::{
        commitment_config::CommitmentConfig,
        pubkey::Pubkey,
        signature::{read_keypair_file, Keypair},
        signer::Signer,
        system_program,
    },
    Client, Cluster,
};
use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use light_poseidon::{Poseidon, PoseidonHasher};

fn generate_test_commitment() -> [u8; 32] {
    let nullifier: [u8; 31] = rand_bytes();
    let secret: [u8; 31] = rand_bytes();

    let mut poseidon = Poseidon::<Fr>::new_circom(2).unwrap();

    // We pad the 31-byte random arrays to 32 bytes for the field elements
    let mut null_32 = [0u8; 32];
    null_32[..31].copy_from_slice(&nullifier);
    let mut sec_32 = [0u8; 32];
    sec_32[..31].copy_from_slice(&secret);

    let nullifier_fr = Fr::from_le_bytes_mod_order(&null_32);
    let secret_fr = Fr::from_le_bytes_mod_order(&sec_32);

    let hash = poseidon.hash(&[nullifier_fr, secret_fr]).unwrap();

    let mut commitment = [0u8; 32];
    let bytes = hash.into_bigint().to_bytes_le();
    commitment.copy_from_slice(&bytes[..32]);

    commitment
}

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    for b in buf.iter_mut() {
        *b = rand::random::<u8>();
    }
    buf
}

/// Helper: creates a fresh pool instance and returns (instance_keypair, merkle_tree_pda)
fn create_test_pool(
    program: &anchor_client::Program<&anchor_client::solana_sdk::signature::Keypair>,
    payer: &anchor_client::solana_sdk::signature::Keypair,
    program_id: &Pubkey,
    denomination: u64,
    height: u8,
) -> (Keypair, Pubkey) {
    let tornado_instance = Keypair::new();
    let (merkle_tree_pda, _bump) = Pubkey::find_program_address(
        &[b"merkle_tree", tornado_instance.pubkey().as_ref()],
        program_id,
    );

    program
        .request()
        .accounts(punkzk_vault::accounts::Initialize {
            payer: payer.pubkey(),
            tornado_instance: tornado_instance.pubkey(),
            merkle_tree: merkle_tree_pda,
            system_program: system_program::ID,
            rent: anchor_client::solana_sdk::sysvar::rent::ID,
        })
        .args(punkzk_vault::instruction::Initialize {
            denomination,
            merkle_tree_height: height,
        })
        .signer(&tornado_instance)
        .send()
        .expect("Failed to initialize pool for deposit test");

    (tornado_instance, merkle_tree_pda)
}

#[test]
fn test_deposit() {
    let program_id_str = "5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn";
    let anchor_wallet = std::env::var("ANCHOR_WALLET").unwrap();
    let payer = read_keypair_file(&anchor_wallet).unwrap();

    let client = Client::new_with_options(Cluster::Localnet, &payer, CommitmentConfig::confirmed());
    let program_id = Pubkey::from_str(program_id_str).unwrap();
    let program = client.program(program_id).unwrap();

    // Create a fresh pool instance (0.1 SOL, height 5 for smaller account)
    let denomination: u64 = 100_000_000; // 0.1 SOL
    let (instance, merkle_tree_pda) =
        create_test_pool(&program, &payer, &program_id, denomination, 5);

    println!(
        "  Pool created: instance={}, merkle_tree={}",
        instance.pubkey(),
        merkle_tree_pda
    );

    // Generate a random commitment
    let commitment = generate_test_commitment();
    println!("  Commitment: {:?}", &commitment[..8]);

    // Deposit
    let tx = program
        .request()
        .accounts(punkzk_vault::accounts::Deposit {
            payer: payer.pubkey(),
            tornado_instance: instance.pubkey(),
            merkle_tree: merkle_tree_pda,
            system_program: system_program::ID,
        })
        .args(punkzk_vault::instruction::Deposit { commitment })
        .send()
        .expect("Deposit should succeed");

    println!("✅ Deposit succeeded! Tx: {}", tx);

    // Verify merkle tree state was updated
    let tree: punkzk_vault::MerkleTree = program
        .account(merkle_tree_pda)
        .expect("Failed to fetch merkle tree after deposit");

    assert_eq!(
        tree.next_index, 1,
        "Next index should be 1 after one deposit"
    );
    assert_eq!(tree.commitments.len(), 1, "Should have 1 commitment");
    assert_eq!(tree.commitments[0], commitment, "Commitment should match");

    println!("✅ Merkle tree state verified after deposit!");
}

#[test]
fn test_deposit_duplicate_commitment_fails() {
    let program_id_str = "5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn";
    let anchor_wallet = std::env::var("ANCHOR_WALLET").unwrap();
    let payer = read_keypair_file(&anchor_wallet).unwrap();

    let client = Client::new_with_options(Cluster::Localnet, &payer, CommitmentConfig::confirmed());
    let program_id = Pubkey::from_str(program_id_str).unwrap();
    let program = client.program(program_id).unwrap();

    let denomination: u64 = 100_000_000;
    let (instance, merkle_tree_pda) =
        create_test_pool(&program, &payer, &program_id, denomination, 5);

    // Generate commitment and deposit once
    let commitment = generate_test_commitment();

    program
        .request()
        .accounts(punkzk_vault::accounts::Deposit {
            payer: payer.pubkey(),
            tornado_instance: instance.pubkey(),
            merkle_tree: merkle_tree_pda,
            system_program: system_program::ID,
        })
        .args(punkzk_vault::instruction::Deposit { commitment })
        .send()
        .expect("First deposit should succeed");

    println!("  First deposit succeeded.");

    // Attempt to deposit the same commitment again — should fail
    let result = program
        .request()
        .accounts(punkzk_vault::accounts::Deposit {
            payer: payer.pubkey(),
            tornado_instance: instance.pubkey(),
            merkle_tree: merkle_tree_pda,
            system_program: system_program::ID,
        })
        .args(punkzk_vault::instruction::Deposit { commitment })
        .send();

    assert!(result.is_err(), "Duplicate commitment deposit should fail");

    println!("✅ Duplicate commitment correctly rejected!");
}

#[test]
fn test_multiple_deposits() {
    let program_id_str = "5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn";
    let anchor_wallet = std::env::var("ANCHOR_WALLET").unwrap();
    let payer = read_keypair_file(&anchor_wallet).unwrap();

    let client = Client::new_with_options(Cluster::Localnet, &payer, CommitmentConfig::confirmed());
    let program_id = Pubkey::from_str(program_id_str).unwrap();
    let program = client.program(program_id).unwrap();

    let denomination: u64 = 100_000_000;
    let (instance, merkle_tree_pda) =
        create_test_pool(&program, &payer, &program_id, denomination, 5);

    // Make 3 deposits with different commitments
    for i in 0..3 {
        let commitment = generate_test_commitment();

        program
            .request()
            .accounts(punkzk_vault::accounts::Deposit {
                payer: payer.pubkey(),
                tornado_instance: instance.pubkey(),
                merkle_tree: merkle_tree_pda,
                system_program: system_program::ID,
            })
            .args(punkzk_vault::instruction::Deposit { commitment })
            .send()
            .expect(&format!("Deposit {} should succeed", i));

        println!("  Deposit {} succeeded", i);
    }

    // Verify state
    let tree: punkzk_vault::MerkleTree = program
        .account(merkle_tree_pda)
        .expect("Failed to fetch merkle tree");

    assert_eq!(tree.next_index, 3, "Next index should be 3");
    assert_eq!(tree.commitments.len(), 3, "Should have 3 commitments");

    println!(
        "✅ Multiple deposits verified! Tree has {} commitments",
        tree.commitments.len()
    );
}
