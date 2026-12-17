// Copyright by contributors to this project.
// SPDX-License-Identifier: (Apache-2.0 OR MIT)

//! Composite ML-DSA-87 + ECDSA-P384 signatures (RFC 10073, `id-MLDSA87-ECDSA-P384-SHA512`).

use alloc::vec::Vec;

use mls_rs_core::crypto::{SignaturePublicKey, SignatureSecretKey};
use mls_rs_crypto_traits::Curve;
use nss_rs::{hash::HashAlgorithm, mldsa};
use zeroize::Zeroizing;

use crate::ec::{self, EcError};

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
const PQ: mldsa::Variant = mldsa::Variant::MlDsa87;
const PQ_PK_LEN: usize = 2592;
const PQ_SIG_LEN: usize = 4627;
const SEED_LEN: usize = mldsa::N_SK;
const T_SCALAR_LEN: usize = 48;
const T_PK_LEN: usize = 97;

pub const PUBLIC_KEY_LEN: usize = PQ_PK_LEN + T_PK_LEN;

/// `ECPrivateKey` (RFC 5915) with the secp384r1 parameters and no public key.
const EC_SK_HEADER: [u8; 7] = [0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
const EC_SK_TRAILER: [u8; 9] = [0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];
const EC_SK_LEN: usize = EC_SK_HEADER.len() + T_SCALAR_LEN + EC_SK_TRAILER.len();

pub const SECRET_KEY_LEN: usize = SEED_LEN + EC_SK_LEN;

#[derive(Debug)]
#[cfg_attr(feature = "std", derive(thiserror::Error))]
pub enum CompositeSigError {
    #[cfg_attr(feature = "std", error("invalid key encoding"))]
    InvalidKey,
    #[cfg_attr(feature = "std", error("invalid signature"))]
    InvalidSignature,
    #[cfg_attr(feature = "std", error(transparent))]
    Ec(EcError),
    #[cfg_attr(feature = "std", error("nss failure: {0:?}"))]
    Nss(nss_rs::Error),
    #[cfg_attr(feature = "std", error("getrandom error: {0:?}"))]
    Rand(getrandom::Error),
}

impl From<EcError> for CompositeSigError {
    fn from(e: EcError) -> Self {
        Self::Ec(e)
    }
}

impl From<nss_rs::Error> for CompositeSigError {
    fn from(e: nss_rs::Error) -> Self {
        Self::Nss(e)
    }
}

fn ec_sk_encode(scalar: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new([&EC_SK_HEADER[..], scalar, &EC_SK_TRAILER[..]].concat())
}

/// Split `ξ || ECPrivateKey` into the ML-DSA seed and the P-384 scalar.
fn split_secret(sk: &[u8]) -> Result<(&[u8; SEED_LEN], &[u8]), CompositeSigError> {
    if sk.len() != SECRET_KEY_LEN {
        return Err(CompositeSigError::InvalidKey);
    }
    let (seed, ec_sk) = sk.split_at(SEED_LEN);
    let (header, rest) = ec_sk.split_at(EC_SK_HEADER.len());
    let (scalar, trailer) = rest.split_at(T_SCALAR_LEN);
    if header != EC_SK_HEADER || trailer != EC_SK_TRAILER {
        return Err(CompositeSigError::InvalidKey);
    }
    Ok((seed.try_into().unwrap(), scalar))
}

fn split_public(pk: &[u8]) -> Result<(&[u8], &[u8]), CompositeSigError> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(CompositeSigError::InvalidKey);
    }
    Ok(pk.split_at(PQ_PK_LEN))
}

fn message_representative(msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CompositeSigError> {
    let len = u8::try_from(ctx.len()).map_err(|_| CompositeSigError::InvalidKey)?;
    let ph = HashAlgorithm::SHA2_512.digest(msg)?;
    Ok([PREFIX, LABEL, &[len], ctx, &ph].concat())
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlDsa87EcdsaP384;

impl MlDsa87EcdsaP384 {
    pub fn signature_key_generate(
        &self,
    ) -> Result<(SignatureSecretKey, SignaturePublicKey), CompositeSigError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        getrandom::fill(&mut seed[..]).map_err(CompositeSigError::Rand)?;
        let (_, pq_pk) = mldsa::keygen_from_seed(PQ, &seed)?;
        let pq_pk = pq_pk.key_data()?;
        let t = ec::generate_keypair(Curve::P384)?;
        let t_secret = Zeroizing::new(t.secret);
        let sk = [&seed[..], &ec_sk_encode(&t_secret)].concat();
        Ok((sk.into(), [pq_pk, &t.public].concat().into()))
    }

    pub fn signature_key_derive_public(
        &self,
        secret_key: &SignatureSecretKey,
    ) -> Result<SignaturePublicKey, CompositeSigError> {
        let (seed, scalar) = split_secret(secret_key)?;
        let (_, pq_pk) = mldsa::keygen_from_seed(PQ, seed)?;
        let pq_pk = pq_pk.key_data()?;
        let t_pk = ec::private_to_public(Curve::P384, scalar)?;
        Ok([pq_pk, &t_pk].concat().into())
    }

    pub fn sign(
        &self,
        secret_key: &SignatureSecretKey,
        data: &[u8],
    ) -> Result<Vec<u8>, CompositeSigError> {
        self.sign_with_context(secret_key, data, &[])
    }

    pub fn verify(
        &self,
        public_key: &SignaturePublicKey,
        signature: &[u8],
        data: &[u8],
    ) -> Result<(), CompositeSigError> {
        self.verify_with_context(public_key, signature, data, &[])
    }

    fn sign_with_context(
        &self,
        secret_key: &[u8],
        data: &[u8],
        ctx: &[u8],
    ) -> Result<Vec<u8>, CompositeSigError> {
        let (seed, scalar) = split_secret(secret_key)?;
        let m = message_representative(data, ctx)?;
        let (pq_sk, _) = mldsa::keygen_from_seed(PQ, seed)?;
        let pq_sig = mldsa::sign(&pq_sk, &m, LABEL)?;
        let t_sig = ec::sign(Curve::P384, scalar, &m)?;
        Ok([pq_sig, t_sig].concat())
    }

    fn verify_with_context(
        &self,
        public_key: &[u8],
        signature: &[u8],
        data: &[u8],
        ctx: &[u8],
    ) -> Result<(), CompositeSigError> {
        let (pq_pk, t_pk) = split_public(public_key)?;
        if signature.len() <= PQ_SIG_LEN {
            return Err(CompositeSigError::InvalidSignature);
        }
        let (pq_sig, t_sig) = signature.split_at(PQ_SIG_LEN);
        let m = message_representative(data, ctx)?;
        let pq_ok = mldsa::verify(&mldsa::import_public_key(PQ, pq_pk)?, &m, LABEL, pq_sig)?;
        let t_ok = ec::verify_der(Curve::P384, t_pk, t_sig, &m)?;
        (pq_ok && t_ok)
            .then_some(())
            .ok_or(CompositeSigError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;
    use serde::Deserialize;

    use super::{
        message_representative, MlDsa87EcdsaP384, PQ_SIG_LEN, PUBLIC_KEY_LEN, SECRET_KEY_LEN,
    };

    #[derive(Deserialize)]
    struct Vector {
        #[serde(with = "hex::serde")]
        m: Vec<u8>,
        #[serde(with = "hex::serde")]
        ctx: Vec<u8>,
        #[serde(with = "hex::serde")]
        pk: Vec<u8>,
        #[serde(with = "hex::serde")]
        sk: Vec<u8>,
        #[serde(with = "hex::serde")]
        s: Vec<u8>,
        #[serde(with = "hex::serde")]
        s_with_context: Vec<u8>,
    }

    fn vector() -> Vector {
        serde_json::from_str(include_str!(
            "../test_data/composite_mldsa87_ecdsa_p384.json"
        ))
        .unwrap()
    }

    // lamps-wg/draft-composite-sigs src/testvectors.json, id-MLDSA87-ECDSA-P384-SHA512.
    #[test]
    fn rfc10073_vector() {
        let v = vector();
        let sig = MlDsa87EcdsaP384;
        assert_eq!(
            sig.signature_key_derive_public(&v.sk.clone().into())
                .unwrap()
                .as_ref(),
            &v.pk[..]
        );
        sig.verify(&v.pk.clone().into(), &v.s, &v.m).unwrap();
        sig.verify_with_context(&v.pk, &v.s_with_context, &v.m, &v.ctx)
            .unwrap();
        assert!(sig
            .verify(&v.pk.clone().into(), &v.s_with_context, &v.m)
            .is_err());

        let ours = sig.sign_with_context(&v.sk, &v.m, &v.ctx).unwrap();
        sig.verify_with_context(&v.pk, &ours, &v.m, &v.ctx).unwrap();
    }

    // RFC 10073 Appendix D message representative layout.
    #[test]
    fn message_representative_layout() {
        let m = message_representative(&[0, 1, 2], b"").unwrap();
        assert!(
            m.starts_with(b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\x00")
        );
        assert_eq!(m.len(), 32 + 33 + 1 + 64);
    }

    #[test]
    fn round_trip() {
        let sig = MlDsa87EcdsaP384;
        let (sk, pk) = sig.signature_key_generate().unwrap();
        assert_eq!(sk.len(), SECRET_KEY_LEN);
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        assert_eq!(sig.signature_key_derive_public(&sk).unwrap(), pk);

        let s = sig.sign(&sk, b"data").unwrap();
        sig.verify(&pk, &s, b"data").unwrap();
        assert!(sig.verify(&pk, &s, b"other").is_err());

        let mut bad_pq = s.clone();
        bad_pq[0] ^= 1;
        assert!(sig.verify(&pk, &bad_pq, b"data").is_err());
        let mut bad_t = s.clone();
        let last = bad_t.len() - 1;
        bad_t[last] ^= 1;
        assert!(sig.verify(&pk, &bad_t, b"data").is_err());
        assert!(sig.verify(&pk, &s[..PQ_SIG_LEN], b"data").is_err());

        let mut bad_sk = sk.to_vec();
        bad_sk[32] ^= 1;
        assert!(sig.sign(&bad_sk.into(), b"data").is_err());
    }
}
