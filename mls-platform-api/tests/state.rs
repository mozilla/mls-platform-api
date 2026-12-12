// Copyright (c) 2024 Mozilla Corporation and contributors.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use mls_platform_api::{GroupConfig, PlatformError};

const KEY: [u8; 32] = [7u8; 32];

fn db(dir: &tempfile::TempDir, name: &str) -> String {
    dir.path().join(name).to_str().unwrap().to_string()
}

#[test]
fn missing_state_is_not_created() -> Result<(), PlatformError> {
    let dir = tempfile::tempdir()?;
    let path = db(&dir, "missing.db");
    let state = mls_platform_api::state_access(&path, Some(&KEY))?;

    let res = mls_platform_api::mls_group_details(&state, b"gid", b"unknown");
    assert!(matches!(res, Err(PlatformError::UnavailableSecret)));

    let res = mls_platform_api::state_delete_group(&state, b"gid", b"unknown");
    assert!(matches!(res, Err(PlatformError::UnavailableSecret)));

    assert!(!std::path::Path::new(&path).exists());
    Ok(())
}

#[test]
fn one_identity_per_state() -> Result<(), PlatformError> {
    let dir = tempfile::tempdir()?;
    let cs = GroupConfig::default().ciphersuite;
    let path = db(&dir, "alice.db");
    let state = mls_platform_api::state_access(&path, Some(&KEY))?;

    mls_platform_api::mls_generate_identity(&state, cs)?;

    let res = mls_platform_api::mls_generate_identity(&state, cs);
    assert!(matches!(res, Err(PlatformError::IdentityAlreadyExists)));

    // With a key the file is encrypted by SQLCipher.
    let header = std::fs::read(&path)?;
    assert!(!header.starts_with(b"SQLite format 3\0"));
    Ok(())
}

#[test]
fn identity_is_bound_to_its_state() -> Result<(), PlatformError> {
    let dir = tempfile::tempdir()?;
    let cs = GroupConfig::default().ciphersuite;
    let alice = mls_platform_api::state_access(&db(&dir, "alice.db"), Some(&KEY))?;
    let bob = mls_platform_api::state_access(&db(&dir, "bob.db"), Some(&KEY))?;

    let alice_id = mls_platform_api::mls_generate_identity(&alice, cs)?;
    let bob_id = mls_platform_api::mls_generate_identity(&bob, cs)?;
    let alice_cred = mls_platform_api::mls_generate_credential_basic(b"alice")?;

    // Alice's identity works with Alice's state only.
    mls_platform_api::mls_generate_key_package(
        &alice,
        &alice_id,
        &alice_cred,
        &Default::default(),
    )?;

    let res = mls_platform_api::mls_generate_key_package(
        &bob,
        &alice_id,
        &alice_cred,
        &Default::default(),
    );
    assert!(matches!(res, Err(PlatformError::UnavailableSecret)));

    let res = mls_platform_api::state_delete_group(&alice, b"gid", &bob_id);
    assert!(matches!(res, Err(PlatformError::UnavailableSecret)));
    Ok(())
}

#[test]
fn state_without_sqlcipher_key() -> Result<(), PlatformError> {
    let dir = tempfile::tempdir()?;
    let cs = GroupConfig::default().ciphersuite;
    let path = db(&dir, "plain.db");
    let state = mls_platform_api::state_access(&path, None)?;

    let id = mls_platform_api::mls_generate_identity(&state, cs)?;
    let cred = mls_platform_api::mls_generate_credential_basic(b"plain")?;
    let gide = mls_platform_api::mls_group_create(
        &mut state.clone(),
        &id,
        &cred,
        None,
        None,
        &Default::default(),
    )?;

    let members = mls_platform_api::mls_group_details(&state, &gide.group_id, &id)?;
    assert_eq!(members.group_epoch, 0);

    // Without SQLCipher the file is a regular SQLite database.
    let header = std::fs::read(&path)?;
    assert!(header.starts_with(b"SQLite format 3\0"));
    Ok(())
}

#[test]
fn state_delete_removes_side_files() -> Result<(), PlatformError> {
    let dir = tempfile::tempdir()?;
    let path = db(&dir, "gone.db");
    for suffix in ["", "-wal", "-shm", "-journal"] {
        std::fs::write(format!("{path}{suffix}"), b"x")?;
    }

    mls_platform_api::state_delete(&path)?;

    for suffix in ["", "-wal", "-shm", "-journal"] {
        assert!(!std::path::Path::new(&format!("{path}{suffix}")).exists());
    }

    // Deleting a missing state is not an error.
    mls_platform_api::state_delete(&path)?;
    Ok(())
}
