// Copyright (c) 2024 Mozilla Corporation and contributors.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use mls_platform_api::MessageOrAck;
use mls_platform_api::PlatformError;

//
// Scenario
//
// * Alice, Bob and Charlie create signing identity (generate_signature_keypair)
// * Alice, Bob and Charlie create credentials (generate_credential_basic)
// * Bob and Charlie create key packages (generate_key_package)
// * Alice creates a group (group_create)
// * Alice proposes to add Bob to the group (group_propose_add)
//   - Alice decides to clear the proposal
// * Alice can propose to add Charlie to the group

#[test]
fn test_clear_pending_proposals() -> Result<(), PlatformError> {
    // Default group configuration
    let group_config = mls_platform_api::GroupConfig::default();

    // Storage states
    let dir = tempfile::tempdir()?;

    // Credentials
    let alice_cred = mls_platform_api::mls_generate_credential_basic("alice".as_bytes())?;
    let bob_cred = mls_platform_api::mls_generate_credential_basic("bob".as_bytes())?;
    let charlie_cred = mls_platform_api::mls_generate_credential_basic("charlie".as_bytes())?;

    println!("\nAlice credential: {}", hex::encode(&alice_cred));
    println!("Bob credential: {}", hex::encode(&bob_cred));
    println!("Charlie credential: {}", hex::encode(&charlie_cred));

    // Create signature keypairs and store them in the state
    let mut alice_state = state(&dir, "alice")?;
    let alice_id = mls_platform_api::mls_generate_identity(&alice_state, group_config.ciphersuite)?;

    let bob_state = state(&dir, "bob")?;
    let bob_id = mls_platform_api::mls_generate_identity(&bob_state, group_config.ciphersuite)?;
    let charlie_state = state(&dir, "charlie")?;
    let charlie_id =
        mls_platform_api::mls_generate_identity(&charlie_state, group_config.ciphersuite)?;

    println!("\nAlice identifier: {}", hex::encode(&alice_id));
    println!("Bob identifier: {}", hex::encode(&bob_id));
    println!("Charlie identifier: {}", hex::encode(&charlie_id));

    // Create Key Package for Bob
    let bob_kp = mls_platform_api::mls_generate_key_package(
        &bob_state,
        &bob_id,
        &bob_cred,
        &Default::default(),
    )?;

    // Create Key Package for Charlie
    let charlie_kp = mls_platform_api::mls_generate_key_package(
        &charlie_state,
        &charlie_id,
        &charlie_cred,
        &Default::default(),
    )?;

    // Create a group with Alice
    let gide = mls_platform_api::mls_group_create(
        &mut alice_state,
        &alice_id,
        &alice_cred,
        None,
        None,
        &Default::default(),
    )?;

    println!("\nGroup created by Alice: {}", hex::encode(&gide.group_id));

    // List the members of the group
    let members = mls_platform_api::mls_group_details(&alice_state, &gide.group_id, &alice_id)?;
    println!("Members (alice, before adding bob): {members:?}");

    //
    // Alice proposes to add Bob to the group
    //
    println!("\nAlice proposes to add Bob to the Group");
    let _commit_output = mls_platform_api::mls_group_propose_add(
        &mut alice_state,
        &gide.group_id,
        &alice_id,
        bob_kp,
    )?;

    // Check if there's a pending proposal
    let pending =
        mls_platform_api::mls_has_pending_proposals(&alice_state, &gide.group_id, &alice_id)?;
    assert!(pending);

    println!("\nAlice proposes to add Charlie to the Group");
    let _commit_output = mls_platform_api::mls_group_propose_add(
        &mut alice_state,
        &gide.group_id,
        &alice_id,
        charlie_kp.clone(),
    )?;

    // Check if there's a pending proposal
    let pending =
        mls_platform_api::mls_has_pending_proposals(&alice_state, &gide.group_id, &alice_id)?;
    assert!(pending);

    // Try to add Charlie while there's a pending proposal - should fail
    println!("\nAlice tries to add Charlie while there's a pending proposal");
    let result = mls_platform_api::mls_group_add(
        &mut alice_state,
        &gide.group_id,
        &alice_id,
        vec![charlie_kp.clone()],
    );

    // Verify we get an error
    assert!(result.is_err());
    println!("Got expected error when trying to add because of pending proposal: {result:?}");

    // Discard the pending proposal
    println!("\nAlice discards the pending proposal");
    mls_platform_api::mls_clear_pending_proposals(&mut alice_state, &gide.group_id, &alice_id)?;

    // Check if there's a pending proposal again
    let pending =
        mls_platform_api::mls_has_pending_proposals(&alice_state, &gide.group_id, &alice_id)?;
    assert!(!pending);

    // Alice can now add Charlie to the group
    println!("\nAlice adds Charlie to the Group");
    let commit_output = mls_platform_api::mls_group_add(
        &mut alice_state,
        &gide.group_id,
        &alice_id,
        vec![charlie_kp.clone()],
    )?;

    // Alice process her own commit
    println!("\nAlice process her commit to add Bob to the Group");
    mls_platform_api::mls_receive(
        &alice_state,
        &alice_id,
        &MessageOrAck::MlsMessage(commit_output.commit),
    )?;

    // List the members of the group
    let members = mls_platform_api::mls_group_details(&alice_state, &gide.group_id, &alice_id)?;
    println!("Members (alice, after adding charlie): {members:?}");

    Ok(())
}

fn state(
    dir: &tempfile::TempDir,
    name: &str,
) -> Result<mls_platform_api::PlatformState, mls_platform_api::PlatformError> {
    let path = dir.path().join(format!("{name}.db"));
    mls_platform_api::state_access(path.to_str().unwrap(), Some(&[0u8; 32]))
}
