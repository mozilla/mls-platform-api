# mls-platform-api

[![Test](https://github.com/mozilla/mls-platform-api/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/mozilla/mls-platform-api/actions/workflows/test.yml?query=branch%3Amain)
[![Test (mc)](https://github.com/mozilla/mls-platform-api/actions/workflows/test.yml/badge.svg?branch=mc)](https://github.com/mozilla/mls-platform-api/actions/workflows/test.yml?query=branch%3Amc)

The Rust backend of Firefox's [Messaging Layer Security](https://www.rfc-editor.org/rfc/rfc9420) Web API. It wraps [mls-rs](https://github.com/awslabs/mls-rs) behind a small, byte-oriented API that Gecko calls through `security/mls/mls_gk`.

## Crates

| Crate | Purpose |
|---|---|
| `mls-platform-api` | Client, group and message operations over a per-client storage. |
| `mls-rs-crypto-nss` | mls-rs `CryptoProvider` backed by NSS via [nss-rs](https://github.com/mozilla/nss-rs). |

The `gecko` feature builds against the NSS that ships in Firefox.

## Storage

Each MLS client (one signature key) lives in its own SQLite database, using the upstream `mls-rs-provider-sqlite`.

- `state_access(path, key)` only describes a database and doesn't touch the disk.
- `mls_generate_identity` is the only call that creates a database. It fails if the database already holds an identity.
- Every other call fails if the database is missing or belongs to another identifier.
- With `Some(key)` the database is opened with SQLCipher. If SQLCipher isn't actually active, the open is refused instead of silently writing plaintext.
- With `None`, at-rest encryption is left to the embedder. Firefox uses this and relies on SQLiteEncryption.
- `state_delete` removes the database and its `-wal`, `-shm` and `-journal` files.

Mapping origins to databases is the embedder's job. Gecko keeps an index of randomly named databases so that file names don't reveal which sites use MLS.

## Cipher suites

The default is `0xF014` (`CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384`, via the `NssCipherSuite` trait), a fully hybrid post-quantum suite. It uses a value from the RFC 9420 private-use range:

| Component | Algorithm |
|---|---|
| KEM | HPKE `0x0051` MLKEM1024-P384 ([draft-ietf-hpke-pq](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/)) |
| KDF, AEAD, hash | HKDF-SHA384, AES-256-GCM, SHA-384 |
| Signature | Composite `MLDSA87-ECDSA-P384-SHA512` ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073)), empty context |

Every group member must run this implementation: no IETF document assigns an MLS cipher suite to this combination yet. Messages are larger than with classical suites:

| Item | Size |
|---|---|
| Signature public key | 2689 bytes |
| HPKE public key / encapsulation | 1665 bytes |
| Signature | about 4.7 KB |
| Identifier | 48 bytes |

`CURVE25519_AES128`, `P256_AES128`, `CURVE25519_CHACHA` and `P384_AES256` are also supported. The suite is fixed per identity, so identities generated before 0.44.0 keep working.

## Example

Alice creates a group, adds Bob, and Bob reads Alice's first message:

```rust
use mls_platform_api::*;

let cs = GroupConfig::default().ciphersuite;
let config = ClientConfig::default();

// One database per client. Nothing is written until the identity exists.
let mut alice = state_access("alice.sqlite", None)?;
let alice_id = mls_generate_identity(&alice, cs)?;
let alice_cred = mls_generate_credential_basic(b"alice")?;

let bob = state_access("bob.sqlite", None)?;
let bob_id = mls_generate_identity(&bob, cs)?;
let bob_cred = mls_generate_credential_basic(b"bob")?;

// Bob publishes a key package; Alice creates a group and adds him.
let bob_kp = mls_generate_key_package(&bob, &bob_id, &bob_cred, &config)?;
let group = mls_group_create(&mut alice, &alice_id, &alice_cred, None, None, &config)?;
let commit = mls_group_add(&mut alice, &group.group_id, &alice_id, vec![bob_kp])?;

// Alice applies her own commit; Bob joins from the Welcome.
mls_receive(&alice, &alice_id, &MessageOrAck::MlsMessage(commit.commit))?;
mls_group_join(&bob, &bob_id, &commit.welcome[0], None)?;

// Alice sends an application message and Bob decrypts it.
let message = mls_send(&alice, &group.group_id, &alice_id, b"hello bob")?;
let (_, received) = mls_receive(&bob, &bob_id, &MessageOrAck::MlsMessage(message))?;
assert_eq!(received, Received::ApplicationMessage(b"hello bob".to_vec()));

// Deleting a client's state removes its database and side files.
state_delete("bob.sqlite")?;
```

The tests in `mls-platform-api/tests/` cover more flows: removals, proposals, updates, pending commits and external commits.

## Building and testing

NSS 3.134 or newer is required. The default suite needs ML-DSA, which NSS has shipped since 3.128.

```sh
cargo build
cargo test
```

Locally, `NSS_DIR` can point at an NSS checkout. Run `cargo test` with `NSS_NO_PKG_CONFIG=1` if the system NSS is older than 3.134.

## Branches and releases

| Branch | Tags | Dependencies |
|---|---|---|
| `main` | `X.Y.Z` | Latest releases. |
| `mc` | `X.Y.Zmc` | Pins what crates vendored in mozilla-central constrain: `rusqlite`/`mls-rs-provider-sqlite` (a single `libsqlite3-sys`), `bincode` 1, and `nss-rs` at mozilla-central's revision. mls-rs crates follow `main`. |

mozilla-central vendors the `mc` tags. `mc` is rebased onto `main` for each release. Each published release gets a CycloneDX SBOM attached (see `.github/workflows/sbom.yml`).

## Security

See [SECURITY.md](SECURITY.md) for how to report vulnerabilities.

## License

Licensed under either of Apache License 2.0 or MIT, at your option.
