// Copyright (c) 2024 Mozilla Corporation and contributors.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use std::{
    collections::HashMap,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use mls_rs::{
    client_builder::MlsConfig,
    crypto::{SignaturePublicKey, SignatureSecretKey},
    error::IntoAnyError,
    identity::{Credential, SigningIdentity},
    mls_rules::{CommitOptions, DefaultMlsRules},
    storage_provider::KeyPackageData,
    CipherSuite, Client, ProtocolVersion,
};

use crate::ClientConfig;

use mls_rs_provider_sqlite::{
    connection_strategy::{
        CipheredConnectionStrategy, ConnectionStrategy, FileConnectionStrategy, SqlCipherConfig,
        SqlCipherKey,
    },
    storage::Item,
    SqLiteDataStorageEngine, SqLiteDataStorageError,
};
use rusqlite::Connection;

use crate::{Identity, PlatformError};

const IDENTIFIER_KEY: &str = "identifier";
const SIGNATURE_DATA_KEY: &str = "signature_data";

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct GroupData {
    state_data: Vec<u8>,
    epoch_data: HashMap<u64, Vec<u8>>,
}

/// State of a single MLS client, stored in its own SQLite database.
///
/// The database is created by `mls_generate_identity`; every other operation
/// requires it to exist. When `db_key` is `None` the database is opened without
/// SQLCipher, e.g. when at-rest encryption is provided by the embedder.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct PlatformState {
    pub db_path: String,
    pub db_key: Option<[u8; 32]>,
}

enum StateConnection {
    Plain(FileConnectionStrategy),
    Ciphered(CipheredConnectionStrategy<FileConnectionStrategy>),
}

impl ConnectionStrategy for StateConnection {
    fn make_connection(&self) -> Result<Connection, SqLiteDataStorageError> {
        match self {
            Self::Plain(s) => s.make_connection(),
            Self::Ciphered(s) => {
                let conn = s.make_connection()?;
                ensure_sqlcipher(&conn)?;
                Ok(conn)
            }
        }
    }
}

/// A plain SQLite ignores `PRAGMA key`, so a keyed database would silently be
/// written in plaintext. This happens when another SQLite (e.g. the one linked
/// by NSS) wins symbol resolution over the bundled SQLCipher.
fn ensure_sqlcipher(conn: &Connection) -> Result<(), SqLiteDataStorageError> {
    match conn.pragma_query_value(None, "cipher_version", |row| row.get::<_, String>(0)) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::QueryReturnedNoRows) => Err(SqLiteDataStorageError::SqlEngineError(
            "SQLCipher is not active; refusing to open a keyed database in plaintext".into(),
        )),
        Err(e) => Err(SqLiteDataStorageError::SqlEngineError(e.into())),
    }
}

fn storage_error(e: SqLiteDataStorageError) -> PlatformError {
    PlatformError::StorageError(e.into_any_error())
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
pub struct TemporaryState {
    pub groups: Arc<Mutex<HashMap<Vec<u8>, GroupData>>>,
    /// signing identity => key data
    pub sigkeys: HashMap<Vec<u8>, SignatureData>,
    pub key_packages: Arc<Mutex<HashMap<Vec<u8>, KeyPackageData>>>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct SignatureData {
    #[serde(with = "hex::serde")]
    pub public_key: Vec<u8>,
    pub cs: u16,
    #[serde(with = "hex::serde")]
    pub secret_key: Vec<u8>,
    pub credential: Option<Credential>,
}

impl PlatformState {
    /// Returns a handle to the state at `db_path`. Does not touch the file system.
    pub fn new(db_path: &str, db_key: Option<&[u8; 32]>) -> Self {
        Self {
            db_path: db_path.to_string(),
            db_key: db_key.copied(),
        }
    }

    pub fn get_signing_identities(&self) -> Result<Vec<Identity>, PlatformError> {
        todo!();
    }

    pub fn client(
        &self,
        myself_identifier: &[u8],
        myself_credential: Option<Credential>,
        version: ProtocolVersion,
        config: &ClientConfig,
    ) -> Result<Client<impl MlsConfig>, PlatformError> {
        let crypto_provider = mls_rs_crypto_nss::NssCryptoProvider::default();

        let engine = self.existing_engine()?;

        let mut myself_sig_data = self
            .get_sig_data(myself_identifier)?
            .ok_or(PlatformError::UnavailableSecret)?;

        let myself_credential = if let Some(cred) = myself_credential {
            myself_sig_data.credential = Some(cred.clone());
            self.store_sigdata(&myself_sig_data)?;

            cred
        } else if let Some(cred) = myself_sig_data.credential {
            cred
        } else {
            return Err(PlatformError::UndefinedIdentity);
        };

        let myself_signing_identity =
            SigningIdentity::new(myself_credential, myself_sig_data.public_key.into());

        let mut builder = mls_rs::client_builder::ClientBuilder::new()
            .key_package_repo(engine.key_package_storage().map_err(storage_error)?)
            .psk_store(engine.pre_shared_key_storage().map_err(storage_error)?)
            .group_state_storage(engine.group_state_storage().map_err(storage_error)?)
            .crypto_provider(crypto_provider)
            .identity_provider(mls_rs::identity::basic::BasicIdentityProvider)
            .signing_identity(
                myself_signing_identity,
                myself_sig_data.secret_key.into(),
                myself_sig_data.cs.into(),
            )
            .protocol_version(version);

        if let Some(key_package_lifetime_s) = config.key_package_lifetime_s {
            builder = builder.key_package_lifetime(Duration::from_secs(key_package_lifetime_s));
        }

        let mls_rules = DefaultMlsRules::new().with_commit_options(
            CommitOptions::default().with_allow_external_commit(config.allow_external_commits),
        );

        builder = builder.mls_rules(mls_rules);

        Ok(builder.build())
    }

    pub fn client_default(
        &self,
        myself_identifier: &[u8],
    ) -> Result<Client<impl MlsConfig>, PlatformError> {
        self.client(
            myself_identifier,
            None,
            ProtocolVersion::MLS_10,
            &Default::default(),
        )
    }

    pub fn insert_sigkey(
        &self,
        myself_sigkey: &SignatureSecretKey,
        myself_pubkey: &SignaturePublicKey,
        cs: CipherSuite,
        identifier: &[u8],
    ) -> Result<(), PlatformError> {
        let signature_data = SignatureData {
            public_key: myself_pubkey.to_vec(),
            cs: *cs,
            secret_key: myself_sigkey.to_vec(),
            credential: None,
        };
        let signature_data =
            bincode::serde::encode_to_vec(&signature_data, bincode::config::legacy())?;

        // This is the only operation allowed to create the database.
        let storage = self
            .engine()?
            .application_data_storage()
            .map_err(storage_error)?;

        if storage
            .get(IDENTIFIER_KEY)
            .map_err(storage_error)?
            .is_some()
        {
            return Err(PlatformError::IdentityAlreadyExists);
        }

        storage
            .transact_insert(&[
                Item::new(IDENTIFIER_KEY.to_string(), identifier.to_vec()),
                Item::new(SIGNATURE_DATA_KEY.to_string(), signature_data),
            ])
            .map_err(storage_error)?;

        Ok(())
    }

    fn store_sigdata(&self, data: &SignatureData) -> Result<(), PlatformError> {
        let data = bincode::serde::encode_to_vec(data, bincode::config::legacy())?;

        self.existing_engine()?
            .application_data_storage()
            .map_err(storage_error)?
            .insert(SIGNATURE_DATA_KEY, &data)
            .map_err(storage_error)?;

        Ok(())
    }

    /// Returns the signature data if this state holds `myself_identifier`.
    pub fn get_sig_data(
        &self,
        myself_identifier: &[u8],
    ) -> Result<Option<SignatureData>, PlatformError> {
        let storage = self
            .existing_engine()?
            .application_data_storage()
            .map_err(storage_error)?;

        let stored_identifier = storage.get(IDENTIFIER_KEY).map_err(storage_error)?;
        if stored_identifier.as_deref() != Some(myself_identifier) {
            return Ok(None);
        }

        storage
            .get(SIGNATURE_DATA_KEY)
            .map_err(storage_error)?
            .map(|data| {
                bincode::serde::decode_from_slice(&data, bincode::config::legacy())
                    .map(|(sd, _)| sd)
                    .map_err(Into::into)
            })
            .transpose()
    }

    fn engine(&self) -> Result<SqLiteDataStorageEngine<impl ConnectionStrategy>, PlatformError> {
        let file_conn = FileConnectionStrategy::new(Path::new(&self.db_path));

        let conn = match self.db_key {
            Some(key) => StateConnection::Ciphered(CipheredConnectionStrategy::new(
                file_conn,
                SqlCipherConfig::new(SqlCipherKey::RawKey(key)),
            )),
            None => StateConnection::Plain(file_conn),
        };

        SqLiteDataStorageEngine::new(conn).map_err(storage_error)
    }

    /// Like `engine`, but fails instead of creating a missing database.
    fn existing_engine(
        &self,
    ) -> Result<SqLiteDataStorageEngine<impl ConnectionStrategy>, PlatformError> {
        if !Path::new(&self.db_path).exists() {
            return Err(PlatformError::UnavailableSecret);
        }

        self.engine()
    }

    pub fn delete_group(&self, gid: &[u8], identifier: &[u8]) -> Result<(), PlatformError> {
        self.get_sig_data(identifier)?
            .ok_or(PlatformError::UnavailableSecret)?;

        self.existing_engine()?
            .group_state_storage()
            .map_err(|_| PlatformError::InternalError)?
            .delete_group(gid)
            .map_err(|_| PlatformError::InternalError)
    }

    /// Deletes the database and its SQLite side files.
    pub fn delete(db_path: &str) -> Result<(), PlatformError> {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            match std::fs::remove_file(format!("{db_path}{suffix}")) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
                _ => {}
            }
        }

        Ok(())
    }
}

// Dependencies for implementation of InMemoryState

// use crate::GroupConfig;
// use mls_rs::mls_rs_codec::{MlsDecode, MlsEncode};
// use mls_rs::{GroupStateStorage, KeyPackageStorage};
// use mls_rs_core::group::{EpochRecord, GroupState};
// use std::{collections::hash_map::Entry, convert::Infallible};

// impl InMemoryState {
//     pub fn new() -> Self {
//         Default::default()
//     }

//     pub fn to_bytes(&self) -> Result<Vec<u8>, PlatformError> {
//         bincode::serialize(self).map_err(Into::into)
//     }

//     pub fn from_bytes(bytes: &[u8]) -> Result<Self, PlatformError> {
//         bincode::deserialize(bytes).map_err(Into::into)
//     }

//     pub fn client(
//         &self,
//         myself: SigningIdentity,
//         group_config: Option<GroupConfig>,
//     ) -> Result<Client<impl MlsConfig>, PlatformError> {
//         let crypto_provider = mls_rs_crypto_nss::NssCryptoProvider::default();
//         let myself_sigkey = self.get_sigkey(&myself)?;

//         let mut builder = mls_rs::client_builder::ClientBuilder::new()
//             .key_package_repo(self.clone())
//             .group_state_storage(self.clone())
//             .crypto_provider(crypto_provider)
//             .identity_provider(mls_rs::identity::basic::BasicIdentityProvider)
//             .signing_identity(
//                 myself,
//                 myself_sigkey.secret_key.into(),
//                 myself_sigkey.cs.into(),
//             );

//         if let Some(config) = group_config {
//             builder = builder
//                 .key_package_extensions(config.options)
//                 .protocol_version(config.version);
//         }

//         Ok(builder.build())
//     }

//     pub fn insert_sigkey(
//         &mut self,
//         myself_sigkey: &SignatureSecretKey,
//         myself_pubkey: &SignaturePublicKey,
//         cs: CipherSuite,
//         identifier: Identity,
//     ) -> Result<(), PlatformError> {
//         let signature_data = SignatureData {
//             public_key: myself_pubkey.to_vec(),
//             cs: *cs,
//             secret_key: myself_sigkey.to_vec(),
//             credential: None,
//         };

//         self.sigkeys.insert(identifier, signature_data);
//         // TODO: We could return the value to indicate if the key
//         // existed (see the definition of insert).
//         Ok(())
//     }

//     pub fn get_sigkey(&self, myself: &SigningIdentity) -> Result<SignatureData, PlatformError> {
//         let key = myself.mls_encode_to_vec()?;

//         self.sigkeys
//             .get(&key)
//             .cloned()
//             .ok_or(PlatformError::UnavailableSecret)
//     }
// }

// impl GroupStateStorage for TemporaryState {
//     type Error = mls_rs::mls_rs_codec::Error;

//     fn max_epoch_id(&self, group_id: &[u8]) -> Result<Option<u64>, Self::Error> {
//         let group_locked = self.groups.lock().unwrap();

//         Ok(group_locked
//             .get(group_id)
//             .and_then(|group_data| group_data.epoch_data.keys().max().copied()))
//     }

//     fn state<T>(&self, group_id: &[u8]) -> Result<Option<T>, Self::Error>
//     where
//         T: GroupState + MlsDecode,
//     {
//         self.groups
//             .lock()
//             .unwrap()
//             .get(group_id)
//             .map(|v| T::mls_decode(&mut v.state_data.as_slice()))
//             .transpose()
//             .map_err(Into::into)
//     }

//     fn epoch<T>(&self, group_id: &[u8], epoch_id: u64) -> Result<Option<T>, Self::Error>
//     where
//         T: EpochRecord + MlsEncode + MlsDecode,
//     {
//         self.groups
//             .lock()
//             .unwrap()
//             .get(group_id)
//             .and_then(|group_data| group_data.epoch_data.get(&epoch_id))
//             .map(|v| T::mls_decode(&mut &v[..]))
//             .transpose()
//             .map_err(Into::into)
//     }

//     fn write<ST, ET>(
//         &mut self,
//         state: ST,
//         epoch_inserts: Vec<ET>,
//         epoch_updates: Vec<ET>,
//     ) -> Result<(), Self::Error>
//     where
//         ST: GroupState + MlsEncode + MlsDecode + Send + Sync,
//         ET: EpochRecord + MlsEncode + MlsDecode + Send + Sync,
//     {
//         let state_data = state.mls_encode_to_vec()?;
//         let mut states = self.groups.lock().unwrap();

//         let group_data = match states.entry(state.id()) {
//             Entry::Occupied(entry) => {
//                 let data = entry.into_mut();
//                 data.state_data = state_data;
//                 data
//             }
//             Entry::Vacant(entry) => entry.insert(GroupData {
//                 state_data,
//                 epoch_data: Default::default(),
//             }),
//         };

//         epoch_inserts.into_iter().try_for_each(|e| {
//             group_data.epoch_data.insert(e.id(), e.mls_encode_to_vec()?);
//             Ok::<_, Self::Error>(())
//         })?;

//         epoch_updates.into_iter().try_for_each(|e| {
//             if let Some(data) = group_data.epoch_data.get_mut(&e.id()) {
//                 *data = e.mls_encode_to_vec()?;
//             };

//             Ok::<_, Self::Error>(())
//         })?;

//         Ok(())
//     }
// }

// impl KeyPackageStorage for TemporaryState {
//     type Error = Infallible;

//     fn insert(&mut self, id: Vec<u8>, pkg: KeyPackageData) -> Result<(), Self::Error> {
//         let mut states = self.key_packages.lock().unwrap();
//         states.insert(id, pkg);
//         Ok(())
//     }

//     fn get(&self, id: &[u8]) -> Result<Option<KeyPackageData>, Self::Error> {
//         Ok(self.key_packages.lock().unwrap().get(id).cloned())
//     }

//     fn delete(&mut self, id: &[u8]) -> Result<(), Self::Error> {
//         let mut states = self.key_packages.lock().unwrap();
//         states.remove(id);
//         Ok(())
//     }
// }

#[cfg(test)]
mod tests {
    use super::SignatureData;

    // Stored signature data must stay readable across the bincode 1.x -> 2.x move.
    #[test]
    fn sigdata_bincode1_wire_compat() {
        #[rustfmt::skip]
        let v1: &[u8] = &[
            4, 0, 0, 0, 0, 0, 0, 0, b'0', b'1', b'0', b'2',
            0x2a, 0,
            2, 0, 0, 0, 0, 0, 0, 0, b'0', b'3',
            0,
        ];
        let sd = SignatureData {
            public_key: vec![1, 2],
            cs: 42,
            secret_key: vec![3],
            credential: None,
        };
        let cfg = bincode::config::legacy();
        assert_eq!(bincode::serde::encode_to_vec(&sd, cfg).unwrap(), v1);

        let (dec, n): (SignatureData, _) = bincode::serde::decode_from_slice(v1, cfg).unwrap();
        assert_eq!(n, v1.len());
        assert_eq!(
            (dec.public_key, dec.cs, dec.secret_key),
            (vec![1, 2], 42, vec![3])
        );
        assert!(dec.credential.is_none());
    }
}
