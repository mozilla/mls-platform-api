// Copyright (c) 2024 Mozilla Corporation and contributors.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use mls_platform_api::{CipherSuite, MessageOrAck, NssCipherSuite, PlatformError, Received};

// Alice creates a group, adds Bob, and Bob sends Alice a message, with both
// identities generated for `cs`. Returns the identifier length.
fn round_trip(cs: CipherSuite) -> Result<usize, PlatformError> {
    let dir = tempfile::tempdir()?;
    let alice_cred = mls_platform_api::mls_generate_credential_basic(b"alice")?;
    let bob_cred = mls_platform_api::mls_generate_credential_basic(b"bob")?;

    let mut alice_state = state(&dir, "alice")?;
    let alice_id = mls_platform_api::mls_generate_identity(&alice_state, cs)?;
    let bob_state = state(&dir, "bob")?;
    let bob_id = mls_platform_api::mls_generate_identity(&bob_state, cs)?;

    let bob_kp = mls_platform_api::mls_generate_key_package(
        &bob_state,
        &bob_id,
        &bob_cred,
        &Default::default(),
    )?;
    assert_eq!(bob_kp.cipher_suite(), Some(cs));

    let gide = mls_platform_api::mls_group_create(
        &mut alice_state,
        &alice_id,
        &alice_cred,
        None,
        None,
        &Default::default(),
    )?;
    let commit =
        mls_platform_api::mls_group_add(&mut alice_state, &gide.group_id, &alice_id, vec![bob_kp])?;
    mls_platform_api::mls_receive(
        &alice_state,
        &alice_id,
        &MessageOrAck::MlsMessage(commit.commit.clone()),
    )?;
    mls_platform_api::mls_group_join(&bob_state, &bob_id, &commit.welcome[0], None)?;

    let msg = mls_platform_api::mls_send(&bob_state, &gide.group_id, &bob_id, b"hello")?;
    let (_, Received::ApplicationMessage(pt)) =
        mls_platform_api::mls_receive(&alice_state, &alice_id, &MessageOrAck::MlsMessage(msg))?
    else {
        panic!("expected an application message");
    };
    assert_eq!(pt, b"hello");

    assert_eq!(alice_id.len(), bob_id.len());
    Ok(alice_id.len())
}

#[test]
fn test_default_ciphersuite_is_pq_hybrid() -> Result<(), PlatformError> {
    let cs = mls_platform_api::GroupConfig::default().ciphersuite;
    assert_eq!(cs, CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384);
    assert_eq!(round_trip(cs)?, 48);
    Ok(())
}

#[test]
fn test_curve25519_identity_still_works() -> Result<(), PlatformError> {
    assert_eq!(round_trip(CipherSuite::CURVE25519_AES128)?, 32);
    Ok(())
}

fn state(
    dir: &tempfile::TempDir,
    name: &str,
) -> Result<mls_platform_api::PlatformState, mls_platform_api::PlatformError> {
    let path = dir.path().join(format!("{name}.db"));
    mls_platform_api::state_access(path.to_str().unwrap(), None)
}
