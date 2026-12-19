// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

use alloc::vec::Vec;

use mls_rs_core::{
    crypto::{CipherSuite, HpkePublicKey, HpkeSecretKey, SignaturePublicKey, SignatureSecretKey},
    error::IntoAnyError,
};
use mls_rs_crypto_hpke::dhkem::{DhKem, DhKemError};
use mls_rs_crypto_traits::{KemResult, KemType};

use crate::{
    composite_sig::{CompositeSigError, MlDsa87EcdsaP384},
    ec_signer::{EcSigner, EcSignerError},
    ecdh::Ecdh,
    hybrid_kem::{HybridKemError, MlKem1024P384},
    kdf::Kdf,
};

/// Cipher suites this provider adds to [`CipherSuite`].
pub trait NssCipherSuite {
    /// `MLS_256_MLKEM1024P384_AES256GCM_SHA384_MLDSA87P384`, a private-use suite (RFC 9420
    /// §17.1): HPKE KEM 0x0051 (MLKEM1024-P384), HKDF-SHA384, AES-256-GCM, SHA-384, and
    /// RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` signatures with an empty context.
    const MLKEM1024P384_AES256GCM_MLDSA87P384: CipherSuite;
}

impl NssCipherSuite for CipherSuite {
    const MLKEM1024P384_AES256GCM_MLDSA87P384: CipherSuite = CipherSuite::new(0xF014);
}

/// The classical suite whose KDF, AEAD and hash a suite uses.
pub(crate) fn classical_params(cipher_suite: CipherSuite) -> CipherSuite {
    if cipher_suite == CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384 {
        CipherSuite::P384_AES256
    } else {
        cipher_suite
    }
}

#[derive(Clone)]
pub enum NssKem {
    Dh(DhKem<Ecdh, Kdf>),
    MlKem1024P384(MlKem1024P384),
}

#[derive(Debug)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum NssKemError {
    #[cfg_attr(feature = "std", error(transparent))]
    Dh(DhKemError),
    #[cfg_attr(feature = "std", error(transparent))]
    Hybrid(HybridKemError),
}

impl IntoAnyError for NssKemError {
    #[cfg(feature = "std")]
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(all(target_arch = "wasm32", mls_build_async), maybe_async::must_be_async(?Send))]
#[cfg_attr(
    all(not(target_arch = "wasm32"), mls_build_async),
    maybe_async::must_be_async
)]
impl KemType for NssKem {
    type Error = NssKemError;

    fn kem_id(&self) -> u16 {
        match self {
            Self::Dh(k) => k.kem_id(),
            Self::MlKem1024P384(k) => k.kem_id(),
        }
    }

    async fn generate_deterministic(
        &self,
        seed: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        match self {
            Self::Dh(k) => k
                .generate_deterministic(seed)
                .await
                .map_err(NssKemError::Dh),
            Self::MlKem1024P384(k) => k
                .generate_deterministic(seed)
                .await
                .map_err(NssKemError::Hybrid),
        }
    }

    async fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        match self {
            Self::Dh(k) => k.generate().await.map_err(NssKemError::Dh),
            Self::MlKem1024P384(k) => k.generate().await.map_err(NssKemError::Hybrid),
        }
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        match self {
            Self::Dh(k) => k.public_key_validate(key).map_err(NssKemError::Dh),
            Self::MlKem1024P384(k) => k.public_key_validate(key).map_err(NssKemError::Hybrid),
        }
    }

    async fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        match self {
            Self::Dh(k) => k.encap(remote_key).await.map_err(NssKemError::Dh),
            Self::MlKem1024P384(k) => k.encap(remote_key).await.map_err(NssKemError::Hybrid),
        }
    }

    async fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        match self {
            Self::Dh(k) => k
                .decap(enc, secret_key, local_public)
                .await
                .map_err(NssKemError::Dh),
            Self::MlKem1024P384(k) => k
                .decap(enc, secret_key, local_public)
                .await
                .map_err(NssKemError::Hybrid),
        }
    }

    fn seed_length_for_derive(&self) -> usize {
        match self {
            Self::Dh(k) => k.seed_length_for_derive(),
            Self::MlKem1024P384(k) => k.seed_length_for_derive(),
        }
    }
}

#[derive(Clone, Debug)]
pub enum NssSigner {
    Ec(EcSigner),
    MlDsa87EcdsaP384(MlDsa87EcdsaP384),
}

#[derive(Debug)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum SignerError {
    #[cfg_attr(feature = "std", error(transparent))]
    Ec(EcSignerError),
    #[cfg_attr(feature = "std", error(transparent))]
    Composite(CompositeSigError),
}

impl NssSigner {
    pub fn new(cipher_suite: CipherSuite) -> Option<Self> {
        if cipher_suite == CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384 {
            Some(Self::MlDsa87EcdsaP384(MlDsa87EcdsaP384))
        } else {
            EcSigner::new(cipher_suite).map(Self::Ec)
        }
    }

    pub fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), SignerError> {
        match self {
            Self::Ec(s) => s.signature_key_generate().map_err(SignerError::Ec),
            Self::MlDsa87EcdsaP384(s) => s.signature_key_generate().map_err(SignerError::Composite),
        }
    }

    pub fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, SignerError> {
        match self {
            Self::Ec(s) => s
                .signature_key_derive_public(secret_key)
                .map_err(SignerError::Ec),
            Self::MlDsa87EcdsaP384(s) => s
                .signature_key_derive_public(secret_key)
                .map_err(SignerError::Composite),
        }
    }

    pub fn sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, SignerError> {
        match self {
            Self::Ec(s) => s.sign(secret_key, data).map_err(SignerError::Ec),
            Self::MlDsa87EcdsaP384(s) => s.sign(secret_key, data).map_err(SignerError::Composite),
        }
    }

    pub fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), SignerError> {
        match self {
            Self::Ec(s) => s
                .verify(public_key, signature, data)
                .map_err(SignerError::Ec),
            Self::MlDsa87EcdsaP384(s) => s
                .verify(public_key, signature, data)
                .map_err(SignerError::Composite),
        }
    }
}

#[cfg(all(test, not(mls_build_async)))]
mod tests {
    use alloc::vec::Vec;
    use mls_rs_core::crypto::{CipherSuite, CipherSuiteProvider, CryptoProvider, HpkeContextR};
    use serde::Deserialize;

    use super::NssCipherSuite;
    use crate::NssCryptoProvider;

    #[derive(Deserialize)]
    struct Encryption {
        #[serde(with = "hex::serde")]
        aad: Vec<u8>,
        #[serde(with = "hex::serde")]
        ct: Vec<u8>,
        #[serde(with = "hex::serde")]
        pt: Vec<u8>,
    }

    #[derive(Deserialize)]
    struct Export {
        #[serde(with = "hex::serde")]
        exporter_context: Vec<u8>,
        #[serde(rename = "L")]
        len: usize,
        #[serde(with = "hex::serde")]
        exported_value: Vec<u8>,
    }

    #[derive(Deserialize)]
    struct Vector {
        mode: u8,
        kdf_id: u16,
        aead_id: u16,
        #[serde(with = "hex::serde")]
        info: Vec<u8>,
        #[serde(rename = "ikmR", with = "hex::serde")]
        ikm_r: Vec<u8>,
        #[serde(rename = "skRm", with = "hex::serde")]
        sk_rm: Vec<u8>,
        #[serde(rename = "pkRm", with = "hex::serde")]
        pk_rm: Vec<u8>,
        #[serde(with = "hex::serde")]
        enc: Vec<u8>,
        encryptions: Vec<Encryption>,
        exports: Vec<Export>,
    }

    // draft-ietf-hpke-pq-05 Appendix A.6, run through the cipher suite provider.
    #[test]
    fn hpke_pq_vectors() {
        let vectors: Vec<Vector> =
            serde_json::from_str(include_str!("../test_data/hpke_mlkem1024_p384.json")).unwrap();
        let cs = NssCryptoProvider::new()
            .cipher_suite_provider(CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384)
            .unwrap();
        for v in vectors {
            assert_eq!((v.mode, v.kdf_id, v.aead_id), (0, 2, 2));
            let (sk, pk) = cs.kem_derive(&v.ikm_r).unwrap();
            assert_eq!(sk.as_ref(), &v.sk_rm[..]);
            assert_eq!(pk.as_ref(), &v.pk_rm[..]);

            let mut ctx = cs.hpke_setup_r(&v.enc, &sk, &pk, &v.info).unwrap();
            for e in &v.encryptions {
                assert_eq!(&ctx.open(Some(&e.aad), &e.ct).unwrap()[..], &e.pt[..]);
            }
            for x in &v.exports {
                let exported = ctx.export(&x.exporter_context, x.len).unwrap();
                assert_eq!(&exported[..], &x.exported_value[..]);
            }
        }
    }

    #[test]
    fn suite_round_trip() {
        let cs = NssCryptoProvider::new()
            .cipher_suite_provider(CipherSuite::MLKEM1024P384_AES256GCM_MLDSA87P384)
            .unwrap();
        let (sk, pk) = cs.signature_key_generate().unwrap();
        let sig = cs.sign(&sk, b"data").unwrap();
        cs.verify(&pk, &sig, b"data").unwrap();
        assert!(cs.verify(&pk, &sig, b"other").is_err());

        let (hsk, hpk) = cs.kem_generate().unwrap();
        let ct = cs.hpke_seal(&hpk, b"info", Some(b"aad"), b"pt").unwrap();
        let pt = cs
            .hpke_open(&ct, &hsk, &hpk, b"info", Some(b"aad"))
            .unwrap();
        assert_eq!(&pt[..], b"pt");
        assert_eq!(cs.hash(b"x").unwrap().len(), 48);
        assert_eq!(cs.kdf_extract_size(), 48);
        assert_eq!(cs.aead_key_size(), 32);
    }
}
