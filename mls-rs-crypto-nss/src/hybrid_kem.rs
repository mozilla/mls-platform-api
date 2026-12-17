// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! MLKEM1024-P384 (draft-irtf-cfrg-concrete-hybrid-kems-04 §4.3, HPKE KEM 0x0051 per
//! draft-ietf-hpke-pq-05).

use alloc::vec::Vec;

use mls_rs_core::{
    crypto::{HpkePublicKey, HpkeSecretKey},
    error::IntoAnyError,
};
use mls_rs_crypto_traits::{Curve, KemResult, KemType};
use nss_rs::{mlkem, PrivateKey};
use sha3::{
    digest::{ExtendableOutput, Update, XofReader},
    Digest, Sha3_256, Shake256,
};
use zeroize::Zeroizing;

use crate::ec::{self, EcError};

pub const KEM_ID: u16 = 0x0051;
pub const SEED_LEN: usize = 32;
pub const PUBLIC_KEY_LEN: usize = PQ_PK_LEN + T_LEN;
pub const CIPHERTEXT_LEN: usize = PQ_CT_LEN + T_LEN;

const LABEL: &[u8] = b"MLKEM1024-P384";
const PQ: mlkem::Variant = mlkem::Variant::MlKem1024;
const PQ_PK_LEN: usize = 1568;
const PQ_CT_LEN: usize = 1568;
const T_SCALAR_LEN: usize = 48;
const T_LEN: usize = 97;

/// Order of the P-384 group, big-endian.
const P384_N: [u8; T_SCALAR_LEN] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc7, 0x63, 0x4d, 0x81, 0xf4, 0x37, 0x2d, 0xdf,
    0x58, 0x1a, 0x0d, 0xb2, 0x48, 0xb0, 0xa7, 0x7a, 0xec, 0xec, 0x19, 0x6a, 0xcc, 0xc5, 0x29, 0x73,
];

#[derive(Debug)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum HybridKemError {
    #[cfg_attr(feature = "std", error("invalid length"))]
    InvalidLength,
    #[cfg_attr(feature = "std", error("P-384 scalar rejected"))]
    ScalarRejected,
    #[cfg_attr(feature = "std", error(transparent))]
    Ec(EcError),
    #[cfg_attr(feature = "std", error("nss failure: {0:?}"))]
    Nss(nss_rs::Error),
    #[cfg_attr(feature = "std", error("getrandom error: {0:?}"))]
    Rand(getrandom::Error),
}

impl From<EcError> for HybridKemError {
    fn from(e: EcError) -> Self {
        Self::Ec(e)
    }
}

impl From<nss_rs::Error> for HybridKemError {
    fn from(e: nss_rs::Error) -> Self {
        Self::Nss(e)
    }
}

impl IntoAnyError for HybridKemError {
    #[cfg(feature = "std")]
    fn into_dyn_error(self) -> Result<Box<dyn std::error::Error + Send + Sync>, Self> {
        Ok(self.into())
    }
}

struct Expanded {
    dk_pq: PrivateKey,
    ek_pq: Vec<u8>,
    dk_t: Zeroizing<Vec<u8>>,
    ek_t: Vec<u8>,
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    parts.iter().for_each(|p| h.update(p));
    h.finalize_xof().read(out);
}

fn combine(ss_pq: &[u8], ss_t: &[u8], ct_t: &[u8], ek_t: &[u8]) -> Vec<u8> {
    Sha3_256::new()
        .chain_update(ss_pq)
        .chain_update(ss_t)
        .chain_update(ct_t)
        .chain_update(ek_t)
        .chain_update(LABEL)
        .finalize()
        .to_vec()
}

fn valid_scalar(s: &[u8]) -> bool {
    s.iter().any(|&b| b != 0) && s < &P384_N[..]
}

fn expand(seed: &[u8]) -> Result<Expanded, HybridKemError> {
    if seed.len() != SEED_LEN {
        return Err(HybridKemError::InvalidLength);
    }
    let mut full = Zeroizing::new([0u8; 64 + T_SCALAR_LEN]);
    shake256(&[seed], &mut full[..]);
    let (seed_pq, seed_t) = full.split_at(64);

    let (dk_pq, ek_pq) = mlkem::keygen_from_seed(PQ, seed_pq.try_into().unwrap())?;
    let ek_pq = ek_pq.key_data()?.to_vec();
    if !valid_scalar(seed_t) {
        return Err(HybridKemError::ScalarRejected);
    }
    let dk_t = Zeroizing::new(seed_t.to_vec());
    let ek_t = ec::private_to_public(Curve::P384, &dk_t)?;
    Ok(Expanded {
        dk_pq,
        ek_pq,
        dk_t,
        ek_t,
    })
}

fn public_key(e: &Expanded) -> HpkePublicKey {
    [&e.ek_pq[..], &e.ek_t[..]].concat().into()
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlKem1024P384;

impl MlKem1024P384 {
    /// HPKE `DeriveKeyPair(ikm)`: `SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)`.
    pub fn derive_key_pair(
        &self,
        ikm: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), HybridKemError> {
        let suite_id = [b"KEM".as_slice(), &KEM_ID.to_be_bytes()].concat();
        let label = b"DeriveKeyPair";
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        shake256(
            &[
                ikm,
                b"HPKE-v1",
                &suite_id,
                &(label.len() as u16).to_be_bytes(),
                label,
                &(SEED_LEN as u16).to_be_bytes(),
            ],
            &mut seed[..],
        );
        self.key_pair_from_seed(&seed[..])
    }

    /// The hybrid KEM's `DeriveKeyPair(seed)`; the private key is the seed itself.
    pub fn key_pair_from_seed(
        &self,
        seed: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), HybridKemError> {
        let e = expand(seed)?;
        Ok((seed.to_vec().into(), public_key(&e)))
    }
}

#[cfg_attr(not(mls_build_async), maybe_async::must_be_sync)]
#[cfg_attr(all(target_arch = "wasm32", mls_build_async), maybe_async::must_be_async(?Send))]
#[cfg_attr(
    all(not(target_arch = "wasm32"), mls_build_async),
    maybe_async::must_be_async
)]
impl KemType for MlKem1024P384 {
    type Error = HybridKemError;

    fn kem_id(&self) -> u16 {
        KEM_ID
    }

    async fn generate_deterministic(
        &self,
        ikm: &[u8],
    ) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        self.derive_key_pair(ikm)
    }

    async fn generate(&self) -> Result<(HpkeSecretKey, HpkePublicKey), Self::Error> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        loop {
            getrandom::fill(&mut seed[..]).map_err(HybridKemError::Rand)?;
            match self.key_pair_from_seed(&seed[..]) {
                Err(HybridKemError::ScalarRejected) => continue,
                r => return r,
            }
        }
    }

    fn public_key_validate(&self, key: &HpkePublicKey) -> Result<(), Self::Error> {
        if key.len() != PUBLIC_KEY_LEN {
            return Err(HybridKemError::InvalidLength);
        }
        let (ek_pq, ek_t) = key.split_at(PQ_PK_LEN);
        // NSS applies the FIPS 203 modulus check only on encapsulation.
        mlkem::encapsulate(&mlkem::import_public_key(PQ, ek_pq)?)?;
        ec::import_public(Curve::P384, ek_t)?;
        Ok(())
    }

    async fn encap(&self, remote_key: &HpkePublicKey) -> Result<KemResult, Self::Error> {
        if remote_key.len() != PUBLIC_KEY_LEN {
            return Err(HybridKemError::InvalidLength);
        }
        let (ek_pq, ek_t) = remote_key.split_at(PQ_PK_LEN);
        let (ss_pq, ct_pq) = mlkem::encapsulate(&mlkem::import_public_key(PQ, ek_pq)?)?;
        let ss_pq = Zeroizing::new(ss_pq);
        let eph = ec::generate_keypair(Curve::P384)?;
        let ss_t = Zeroizing::new(ec::ecdh(Curve::P384, &eph.secret, ek_t)?);
        let ss = combine(&ss_pq[..], &ss_t, &eph.public, ek_t);
        Ok(KemResult::new(ss, [ct_pq, eph.public].concat()))
    }

    async fn decap(
        &self,
        enc: &[u8],
        secret_key: &HpkeSecretKey,
        _local_public: &HpkePublicKey,
    ) -> Result<Vec<u8>, Self::Error> {
        if enc.len() != CIPHERTEXT_LEN {
            return Err(HybridKemError::InvalidLength);
        }
        let (ct_pq, ct_t) = enc.split_at(PQ_CT_LEN);
        let e = expand(secret_key)?;
        let ss_pq = Zeroizing::new(mlkem::decapsulate(&e.dk_pq, ct_pq)?);
        let ss_t = Zeroizing::new(ec::ecdh(Curve::P384, &e.dk_t, ct_t)?);
        Ok(combine(&ss_pq[..], &ss_t, ct_t, &e.ek_t))
    }

    fn seed_length_for_derive(&self) -> usize {
        SEED_LEN
    }
}

#[cfg(all(test, not(mls_build_async)))]
mod tests {
    use alloc::vec::Vec;
    use mls_rs_core::crypto::HpkeSecretKey;
    use mls_rs_crypto_traits::KemType;
    use serde::Deserialize;

    use super::{MlKem1024P384, CIPHERTEXT_LEN, PQ_PK_LEN, PUBLIC_KEY_LEN};

    #[derive(Deserialize)]
    struct CfrgVector {
        #[serde(with = "hex::serde")]
        seed: Vec<u8>,
        #[serde(with = "hex::serde")]
        encapsulation_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        decapsulation_key: Vec<u8>,
        #[serde(with = "hex::serde")]
        ciphertext: Vec<u8>,
        #[serde(with = "hex::serde")]
        shared_secret: Vec<u8>,
    }

    // draft-irtf-cfrg-concrete-hybrid-kems test-vectors.json, "mlkem1024_p384".
    #[test]
    fn cfrg_vectors() {
        let vectors: Vec<CfrgVector> =
            serde_json::from_str(include_str!("../test_data/mlkem1024_p384.json")).unwrap();
        assert_eq!(vectors.len(), 10);
        let kem = MlKem1024P384;
        for v in vectors {
            let (sk, pk) = kem.key_pair_from_seed(&v.seed).unwrap();
            assert_eq!(sk.as_ref(), &v.decapsulation_key[..]);
            assert_eq!(pk.as_ref(), &v.encapsulation_key[..]);
            kem.public_key_validate(&pk).unwrap();
            let ss = kem.decap(&v.ciphertext, &sk, &pk).unwrap();
            assert_eq!(ss, v.shared_secret);
        }
    }

    #[derive(Deserialize)]
    struct HpkeVector {
        #[serde(rename = "ikmR", with = "hex::serde")]
        ikm_r: Vec<u8>,
        #[serde(rename = "skRm", with = "hex::serde")]
        sk_rm: Vec<u8>,
        #[serde(rename = "pkRm", with = "hex::serde")]
        pk_rm: Vec<u8>,
        #[serde(with = "hex::serde")]
        enc: Vec<u8>,
        #[serde(with = "hex::serde")]
        shared_secret: Vec<u8>,
    }

    // draft-ietf-hpke-pq-05 Appendix A.6 (hpkewg/hpke-pq test-vectors.json, kem_id 0x0051).
    #[test]
    fn hpke_pq_kem_vectors() {
        let vectors: Vec<HpkeVector> =
            serde_json::from_str(include_str!("../test_data/hpke_mlkem1024_p384.json")).unwrap();
        let kem = MlKem1024P384;
        for v in vectors {
            let (sk, pk) = kem.derive_key_pair(&v.ikm_r).unwrap();
            assert_eq!(sk.as_ref(), &v.sk_rm[..]);
            assert_eq!(pk.as_ref(), &v.pk_rm[..]);
            assert_eq!(kem.decap(&v.enc, &sk, &pk).unwrap(), v.shared_secret);
        }
    }

    #[test]
    fn round_trip() {
        let kem = MlKem1024P384;
        let (sk, pk) = kem.generate().unwrap();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let r = kem.encap(&pk).unwrap();
        assert_eq!(r.enc.len(), CIPHERTEXT_LEN);
        assert_eq!(kem.decap(&r.enc, &sk, &pk).unwrap(), r.shared_secret);

        let mut bad = r.enc.clone();
        bad[0] ^= 1;
        assert_ne!(kem.decap(&bad, &sk, &pk).unwrap(), r.shared_secret);
        let mut bad = r.enc.clone();
        bad[CIPHERTEXT_LEN - 1] ^= 1;
        assert!(kem.decap(&bad, &sk, &pk).is_err());
        assert!(kem.decap(&r.enc[1..], &sk, &pk).is_err());
        assert!(kem
            .decap(&r.enc, &HpkeSecretKey::from(vec![0u8; 31]), &pk)
            .is_err());
    }

    #[test]
    fn invalid_public_keys() {
        let kem = MlKem1024P384;
        let (_, pk) = kem.generate().unwrap();
        let mut bad = pk.to_vec();
        bad[PUBLIC_KEY_LEN - 1] ^= 1;
        assert!(kem.public_key_validate(&bad.into()).is_err());
        assert!(kem.public_key_validate(&pk[1..].to_vec().into()).is_err());
        assert!(kem.encap(&pk[1..].to_vec().into()).is_err());

        // ML-KEM coefficients 0xfff are not reduced mod q.
        let mut unreduced = pk.to_vec();
        unreduced[..PQ_PK_LEN].fill(0xff);
        assert!(kem.public_key_validate(&unreduced.into()).is_err());
    }
}
