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

#[test]
fn test_initialize() {
    let program_id = "5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn";
    let anchor_wallet = std::env::var("ANCHOR_WALLET").unwrap();
    let payer = read_keypair_file(&anchor_wallet).unwrap();

    let client = Client::new_with_options(Cluster::Localnet, &payer, CommitmentConfig::confirmed());
    let program_id = Pubkey::from_str(program_id).unwrap();
    let program = client.program(program_id).unwrap();

    // Generate a new keypair for the tornado instance
    let tornado_instance = Keypair::new();

    // Derive the merkle tree PDA
    let (merkle_tree_pda, _bump) = Pubkey::find_program_address(
        &[b"merkle_tree", tornado_instance.pubkey().as_ref()],
        &program_id,
    );

    let denomination: u64 = 100_000_000; // 0.1 SOL in lamports
    let merkle_tree_height: u8 = 5; // Small height for devnet testing (max 32 leaves)

    let tx = program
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
            merkle_tree_height,
        })
        .signer(&tornado_instance)
        .send()
        .expect("Failed to initialize tornado instance");

    println!(
        "✅ Initialize succeeded! Tx: {}\n  Instance: {}\n  Merkle Tree: {}",
        tx,
        tornado_instance.pubkey(),
        merkle_tree_pda
    );

    // Verify the instance was initialized correctly by fetching the account
    let instance_account: punkzk_vault::TornadoInstance = program
        .account(tornado_instance.pubkey())
        .expect("Failed to fetch tornado instance");

    assert!(
        instance_account.is_initialized,
        "Instance should be initialized"
    );
    assert_eq!(
        instance_account.denomination, denomination,
        "Denomination should match"
    );
    assert_eq!(
        instance_account.merkle_tree_height, merkle_tree_height,
        "Merkle tree height should match"
    );
    assert_eq!(
        instance_account.merkle_tree, merkle_tree_pda,
        "Merkle tree pubkey should match"
    );

    println!("✅ Instance state verified!");

    // Verify the merkle tree was initialized
    let tree_account: punkzk_vault::MerkleTree = program
        .account(merkle_tree_pda)
        .expect("Failed to fetch merkle tree");

    assert!(tree_account.is_initialized, "Tree should be initialized");
    assert_eq!(
        tree_account.height, merkle_tree_height,
        "Height should match"
    );
    assert_eq!(tree_account.next_index, 0, "Next index should be 0");
    assert_eq!(tree_account.current_index, 0, "Current index should be 0");
    assert_eq!(
        tree_account.filled_subtrees.len(),
        merkle_tree_height as usize,
        "Filled subtrees length should match height"
    );

    println!("✅ Merkle tree state verified!");
}

#[test]
fn test_initialize_different_denominations() {
    let program_id = "5RnAtgkezoRF4WC4zVA2dPPGCxc91vBeMfAN3mbsobTn";
    let anchor_wallet = std::env::var("ANCHOR_WALLET").unwrap();
    let payer = read_keypair_file(&anchor_wallet).unwrap();

    let client = Client::new_with_options(Cluster::Devnet, &payer, CommitmentConfig::confirmed());
    let program_id = Pubkey::from_str(program_id).unwrap();
    let program = client.program(program_id).unwrap();

    // Test with 1 SOL denomination
    let tornado_instance = Keypair::new();
    let (merkle_tree_pda, _bump) = Pubkey::find_program_address(
        &[b"merkle_tree", tornado_instance.pubkey().as_ref()],
        &program_id,
    );

    let denomination: u64 = 1_000_000_000; // 1 SOL
    let merkle_tree_height: u8 = 5; // Small tree for devnet testing

    let tx = program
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
            merkle_tree_height,
        })
        .signer(&tornado_instance)
        .send()
        .expect("Failed to initialize 1 SOL instance");

    println!("✅ 1 SOL instance initialized! Tx: {}", tx);

    let instance_account: punkzk_vault::TornadoInstance = program
        .account(tornado_instance.pubkey())
        .expect("Failed to fetch");

    assert_eq!(instance_account.denomination, 1_000_000_000);
    println!("✅ 1 SOL denomination verified!");
}
