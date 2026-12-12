// Copyright (c) 2024 Mozilla Corporation and contributors.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use mls_platform_api::PlatformError;

//
// Scenario
//
// * Alice, Bob, Charlie and Diana create signing identity (generate_signature_keypair)
// * Alice, Bob, Charlie and Diana create credentials (generate_credential_basic)
// * Bob and Charlie create key packages (generate_key_package)
// * Alice creates a group (group_create)

#[test]
fn test_group_create() -> Result<(), PlatformError> {
    // Default group configuration
    let group_config = mls_platform_api::GroupConfig::default();

    // Storage states
    let dir = tempfile::tempdir()?;

    // Credentials
    let alice_cred = mls_platform_api::mls_generate_credential_basic("alice".as_bytes())?;

    println!("\nAlice credential: {}", hex::encode(&alice_cred));

    // Create signature keypairs and store them in the state
    let mut alice_state = state(&dir, "alice")?;
    let alice_id = mls_platform_api::mls_generate_identity(&alice_state, group_config.ciphersuite)?;

    println!("\nAlice identifier: {}", hex::encode(&alice_id));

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
    println!("Members (alice, empty group): {members:?}");

    Ok(())
}

fn state(
    dir: &tempfile::TempDir,
    name: &str,
) -> Result<mls_platform_api::PlatformState, mls_platform_api::PlatformError> {
    let path = dir.path().join(format!("{name}.db"));
    mls_platform_api::state_access(path.to_str().unwrap(), Some(&[0u8; 32]))
}
