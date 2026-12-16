#[rustfmt::skip]
#[allow(dead_code)]
mod uov_impl;

use std::convert::TryInto;

use base64_turbo::URL_SAFE_NO_PAD;
use ct_codecs::{Base64UrlSafeNoPadding, Encoder}; // constant-time, for private keys
use serde::{de::DeserializeOwned, Serialize};
use zeroize::Zeroizing;

use self::uov_impl::{Params, PublicKey, SecretKey, UOV_IS};
use crate::algorithms::jwk::{
    decode_fixed, decode_secret, thumbprint, Jwk, JwkDescriptor, JwkMembers, KeyRole, KeyType,
    MAX_JWK_LENGTH,
};
use crate::claims::*;
use crate::common::*;
use crate::error::*;
use crate::jwt_header::*;
use crate::token::*;

const SEED_LEN: usize = 32;

fn uov_jwk_descriptor(alg: &'static str, params: &'static Params, role: KeyRole) -> JwkDescriptor {
    let public_len = URL_SAFE_NO_PAD.encoded_len(params.public_key_len());
    JwkDescriptor {
        max_length: MAX_JWK_LENGTH + public_len,
        ..JwkDescriptor::new(KeyType::Akp, None, alg, role)
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct UOVPublicKey(PublicKey);

impl std::fmt::Debug for UOVPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UOVPublicKey")
            .field("algorithm", &self.0.params().name)
            .finish()
    }
}

impl UOVPublicKey {
    pub(crate) fn from_bytes(params: &'static Params, raw: &[u8]) -> Result<Self, Error> {
        let pk = PublicKey::from_bytes(params, raw).map_err(|_| JWTError::InvalidPublicKey)?;
        Ok(UOVPublicKey(pk))
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.as_bytes().to_vec()
    }

    pub(crate) fn verify(&self, msg: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.0
            .verify(msg, signature)
            .map_err(|_| JWTError::InvalidSignature)?;
        Ok(())
    }

    pub(crate) fn from_jwk(
        jwk: &str,
        alg: &'static str,
        params: &'static Params,
    ) -> Result<(Self, Option<String>), Error> {
        let jwk = Jwk::parse(
            jwk,
            &uov_jwk_descriptor(alg, params, KeyRole::SignaturePublic),
        )?;
        let raw = decode_fixed(jwk.public(), params.public_key_len())
            .ok_or(JWTError::InvalidPublicKey)?;
        Ok((Self::from_bytes(params, &raw)?, jwk.kid().map(Into::into)))
    }

    pub(crate) fn to_jwk(&self, alg: &'static str, key_id: Option<&str>) -> String {
        let public = URL_SAFE_NO_PAD.encode(self.as_bytes());
        let members = JwkMembers {
            public: Some(&public),
            ..Default::default()
        };
        uov_jwk_descriptor(alg, self.0.params(), KeyRole::SignaturePublic).export(members, key_id)
    }

    pub(crate) fn jwk_thumbprint(&self, alg: &str) -> String {
        thumbprint(&[
            ("alg", alg),
            ("kty", "AKP"),
            ("pub", &URL_SAFE_NO_PAD.encode(self.as_bytes())),
        ])
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct UOVKeyPair {
    sk: SecretKey,
    pk: UOVPublicKey,
    metadata: Option<KeyMetadata>,
}

impl std::fmt::Debug for UOVKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PKey").field("algorithm", &"UOV").finish()
    }
}

impl UOVKeyPair {
    fn new((pk, sk): (PublicKey, SecretKey)) -> Self {
        UOVKeyPair {
            sk,
            pk: UOVPublicKey(pk),
            metadata: None,
        }
    }

    pub(crate) fn from_bytes(params: &'static Params, raw: &[u8]) -> Result<Self, Error> {
        let seed = raw.try_into().map_err(|_| JWTError::InvalidKeyPair)?;
        Ok(Self::new(params.keypair_from_seed(seed)))
    }

    fn seed(&self) -> &[u8] {
        &self.sk.as_bytes()[..SEED_LEN]
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.seed().to_vec()
    }

    pub fn public_key(&self) -> UOVPublicKey {
        self.pk.clone()
    }

    pub(crate) fn generate(params: &'static Params) -> Self {
        Self::new(params.keypair(&mut rand::rng()))
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.sk.sign(msg, &mut rand::rng())?)
    }

    pub(crate) fn from_jwk(
        jwk: &str,
        alg: &'static str,
        params: &'static Params,
    ) -> Result<(Self, Option<String>), Error> {
        let jwk = Jwk::parse(
            jwk,
            &uov_jwk_descriptor(alg, params, KeyRole::SignaturePrivate),
        )?;
        // Key generation is slow, so `pub` is checked first.
        let public =
            decode_fixed(jwk.public(), params.public_key_len()).ok_or(JWTError::InvalidKeyPair)?;
        let seed = decode_secret(jwk.private(), SEED_LEN).ok_or(JWTError::InvalidKeyPair)?;
        let key_pair = Self::from_bytes(params, &seed)?;
        ensure!(key_pair.pk.as_bytes() == public, JWTError::InvalidKeyPair);
        Ok((key_pair, jwk.kid().map(Into::into)))
    }

    pub(crate) fn to_jwk(&self, alg: &'static str, key_id: Option<&str>) -> String {
        let public = URL_SAFE_NO_PAD.encode(self.pk.as_bytes());
        let private =
            Zeroizing::new(Base64UrlSafeNoPadding::encode_to_string(self.seed()).unwrap());
        let members = JwkMembers {
            public: Some(&public),
            private: Some(&private),
            ..Default::default()
        };
        uov_jwk_descriptor(alg, self.sk.params(), KeyRole::SignaturePrivate).export(members, key_id)
    }
}

pub trait UOVKeyPairLike {
    fn jwt_alg_name() -> &'static str;
    fn key_pair(&self) -> &UOVKeyPair;
    fn key_id(&self) -> &Option<String>;
    fn metadata(&self) -> &Option<KeyMetadata>;
    fn attach_metadata(&mut self, metadata: KeyMetadata) -> Result<(), Error>;

    fn sign<CustomClaims: Serialize>(
        &self,
        claims: JWTClaims<CustomClaims>,
    ) -> Result<String, Error> {
        self.sign_with_options(claims, &Default::default())
    }

    fn sign_with_options<CustomClaims: Serialize>(
        &self,
        claims: JWTClaims<CustomClaims>,
        opts: &HeaderOptions,
    ) -> Result<String, Error> {
        let jwt_header = JWTHeader::new(Self::jwt_alg_name().to_string(), self.key_id().clone())
            .with_key_metadata(self.metadata())
            .with_options(opts);
        Token::build(&jwt_header, claims, |authenticated| {
            self.key_pair().sign(authenticated.as_bytes())
        })
    }
}

pub trait UOVPublicKeyLike {
    fn jwt_alg_name() -> &'static str;
    fn public_key(&self) -> &UOVPublicKey;
    fn key_id(&self) -> &Option<String>;
    fn set_key_id(&mut self, key_id: String);

    fn verify_token<CustomClaims: DeserializeOwned>(
        &self,
        token: &str,
        options: Option<VerificationOptions>,
    ) -> Result<JWTClaims<CustomClaims>, Error> {
        Token::verify(
            Self::jwt_alg_name(),
            token,
            options,
            |authenticated, signature| {
                self.public_key()
                    .verify(authenticated.as_bytes(), signature)
            },
            |_salt: Option<&[u8]>| Ok(()),
        )
    }

    fn create_key_id(&mut self) -> &str {
        self.set_key_id(
            URL_SAFE_NO_PAD.encode(hmac_sha256::Hash::hash(self.public_key().as_bytes())),
        );
        self.key_id().as_ref().map(|x| x.as_str()).unwrap()
    }
}

#[derive(Clone)]
pub struct UOVIsKeyPair {
    key_pair: UOVKeyPair,
    key_id: Option<String>,
}

impl std::fmt::Debug for UOVIsKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PKey")
            .field("algorithm", &"UOV-Is")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct UOVIsPublicKey {
    pk: UOVPublicKey,
    key_id: Option<String>,
}

impl UOVKeyPairLike for UOVIsKeyPair {
    fn jwt_alg_name() -> &'static str {
        "UOV-Is"
    }

    fn key_pair(&self) -> &UOVKeyPair {
        &self.key_pair
    }

    fn key_id(&self) -> &Option<String> {
        &self.key_id
    }

    fn metadata(&self) -> &Option<KeyMetadata> {
        &self.key_pair.metadata
    }

    fn attach_metadata(&mut self, metadata: KeyMetadata) -> Result<(), Error> {
        self.key_pair.metadata = Some(metadata);
        Ok(())
    }
}

impl UOVIsKeyPair {
    /// Import a key pair from its 32-byte seed.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        Ok(UOVIsKeyPair {
            key_pair: UOVKeyPair::from_bytes(&UOV_IS, raw)?,
            key_id: None,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.key_pair.to_bytes()
    }

    pub fn public_key(&self) -> UOVIsPublicKey {
        UOVIsPublicKey {
            pk: self.key_pair.public_key(),
            key_id: self.key_id.clone(),
        }
    }

    pub fn generate() -> Self {
        UOVIsKeyPair {
            key_pair: UOVKeyPair::generate(&UOV_IS),
            key_id: None,
        }
    }

    pub fn with_key_id(mut self, key_id: &str) -> Self {
        self.key_id = Some(key_id.to_string());
        self
    }

    /// Import a key pair from a private AKP JWK, with `alg: UOV-Is`.
    ///
    /// `priv` must contain the 32-byte seed.
    /// See [strict JWK validation](crate#strict-jwk-validation) for the other rules.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (key_pair, key_id) = UOVKeyPair::from_jwk(jwk, Self::jwt_alg_name(), &UOV_IS)?;
        Ok(UOVIsKeyPair { key_pair, key_id })
    }

    /// Export the key pair as a JWK, private key included.
    ///
    /// Use `public_key().to_jwk()` to share the public key.
    pub fn to_jwk(&self) -> String {
        self.key_pair
            .to_jwk(Self::jwt_alg_name(), self.key_id.as_deref())
    }

    /// The JWK thumbprint of the public key, which includes its algorithm.
    pub fn jwk_thumbprint(&self) -> String {
        self.key_pair.pk.jwk_thumbprint(Self::jwt_alg_name())
    }
}

impl UOVPublicKeyLike for UOVIsPublicKey {
    fn jwt_alg_name() -> &'static str {
        "UOV-Is"
    }

    fn public_key(&self) -> &UOVPublicKey {
        &self.pk
    }

    fn key_id(&self) -> &Option<String> {
        &self.key_id
    }

    fn set_key_id(&mut self, key_id: String) {
        self.key_id = Some(key_id);
    }
}

impl UOVIsPublicKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        Ok(UOVIsPublicKey {
            pk: UOVPublicKey::from_bytes(&UOV_IS, raw)?,
            key_id: None,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.pk.to_bytes()
    }

    pub fn with_key_id(mut self, key_id: &str) -> Self {
        self.key_id = Some(key_id.to_string());
        self
    }

    /// Import a public key from an AKP JWK, with `alg: UOV-Is`.
    ///
    /// See [strict JWK validation](crate#strict-jwk-validation) for the rules.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (pk, key_id) = UOVPublicKey::from_jwk(jwk, Self::jwt_alg_name(), &UOV_IS)?;
        Ok(UOVIsPublicKey { pk, key_id })
    }

    /// Export the public key as an AKP JWK, with `alg: UOV-Is` and `use: sig`.
    pub fn to_jwk(&self) -> String {
        self.pk.to_jwk(Self::jwt_alg_name(), self.key_id.as_deref())
    }

    /// The JWK thumbprint of the key, which includes its algorithm.
    pub fn jwk_thumbprint(&self) -> String {
        self.pk.jwk_thumbprint(Self::jwt_alg_name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ct_codecs::{Decoder, Hex};

    use crate::algorithms::jwk_test_vectors;
    use crate::algorithms::test_util::{error_of, json as value, member_bytes, with};
    use crate::algorithms::MLDSA44KeyPair;

    #[test]
    fn pinned_vector() {
        let vector = value(jwk_test_vectors::UOVIS_JOSE);
        let seed = member_bytes(jwk_test_vectors::UOVIS_JOSE, "priv");
        let key_pair = UOVIsKeyPair::from_bytes(&seed).unwrap();
        assert_eq!(key_pair.to_bytes(), seed);
        assert_eq!(key_pair.jwk_thumbprint(), vector["kid"]);

        // The token was issued at 1796826203, and is valid for an hour.
        let options = VerificationOptions {
            artificial_time: Some(coarsetime::Duration::from_secs(1796826203)),
            ..Default::default()
        };
        let claims = key_pair
            .public_key()
            .verify_token::<NoCustomClaims>(vector["jws"].as_str().unwrap(), Some(options))
            .unwrap();
        assert_eq!(claims.subject.as_deref(), Some("pinned vector"));
    }

    /// Entry 0 of pqov's uov-Is KAT, from pqov commit 7409e03.
    #[test]
    fn pqov_kat() {
        let hex = |s: &str| Hex::decode_to_vec(s, None).unwrap();
        let seed = hex("7c9935a0b07694aa0c6d10e4db6b1add2fd81a25ccb148032dcd739936737f2d");
        let msg = hex("d81c4d8d734fcbfbeade3d3f8a039faa2a2c9957e835ad55b22e75bf57bb556ac8");
        let sig = hex(
            "a355a5e07ae95394b9d6f2ffd2323583f62d9673b4410d8702c697ee0f36156da6b3e34deb043c63d85c1b9c3cae7c9f\
             a01aca369305a93a592401cc35f807395e99d24b4f54f6be3ec9c0ff1a9017a48626ed79d451140800e03b59b956f821",
        );
        let key_pair = UOVIsKeyPair::from_bytes(&seed).unwrap();
        let public_key = key_pair.public_key();
        assert_eq!(
            Hex::encode_to_string(hmac_sha256::Hash::hash(&public_key.to_bytes())).unwrap(),
            "23fd21df1a5db461a200e1987c3429e679122c5a27fe0085e0efbb2fbfaa0b71"
        );
        public_key.pk.verify(&msg, &sig).unwrap();

        // With the reference's salt, signing must give the reference's signature.
        let salt = &sig[sig.len() - 16..];
        let resigned = key_pair.key_pair.sk.sign(&msg, &mut FixedSalt(salt));
        assert_eq!(resigned.unwrap(), sig);
    }

    struct FixedSalt<'a>(&'a [u8]);

    impl rand::TryRng for FixedSalt<'_> {
        type Error = core::convert::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unimplemented!()
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unimplemented!()
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
            out.copy_from_slice(self.0);
            Ok(())
        }
    }

    impl rand::TryCryptoRng for FixedSalt<'_> {}

    #[test]
    fn raw_keys() {
        let raw = vec![0x5a; UOV_IS.public_key_len()];
        let public_key = UOVIsPublicKey::from_bytes(&raw).unwrap();
        assert_eq!(public_key.to_bytes(), raw);
        assert!(format!("{:?}", public_key).len() < 200);
        assert!(matches!(
            error_of(UOVIsPublicKey::from_bytes(&raw[1..])),
            JWTError::InvalidPublicKey
        ));
        assert!(matches!(
            error_of(UOVIsKeyPair::from_bytes(&[0; SEED_LEN - 1])),
            JWTError::InvalidKeyPair
        ));
    }

    #[test]
    fn jwk_size_limit() {
        let limit = uov_jwk_descriptor("UOV-Is", &UOV_IS, KeyRole::SignaturePublic).max_length;
        assert_eq!(limit, MAX_JWK_LENGTH + 549_547);
    }

    #[test]
    fn jwk_import_errors() {
        let key_pair = UOVIsKeyPair::generate();
        let private_jwk = key_pair.to_jwk();
        let pk = key_pair.public_key().to_bytes();
        let short_pub = URL_SAFE_NO_PAD.encode(&pk[1..]);
        let public_jwk = with(
            &key_pair.public_key().to_jwk(),
            "pub",
            short_pub.clone().into(),
        );
        assert!(matches!(
            error_of(UOVIsPublicKey::from_jwk(&public_jwk)),
            JWTError::InvalidPublicKey
        ));

        let mut other_pk = pk;
        other_pk[0] ^= 1;
        // ML-DSA keys are also stored as a 32-byte seed.
        let mldsa_jwk = MLDSA44KeyPair::generate().to_jwk();
        for jwk in [
            with(
                &private_jwk,
                "priv",
                URL_SAFE_NO_PAD.encode(&key_pair.to_bytes()[1..]).into(),
            ),
            with(&private_jwk, "pub", short_pub.into()),
            with(
                &private_jwk,
                "pub",
                URL_SAFE_NO_PAD.encode(&other_pk).into(),
            ),
            with(&mldsa_jwk, "alg", "UOV-Is".into()),
        ] {
            assert!(matches!(
                error_of(UOVIsKeyPair::from_jwk(&jwk)),
                JWTError::InvalidKeyPair
            ));
        }
    }

    #[test]
    fn jwk_round_trip() {
        let key_pair = UOVIsKeyPair::generate().with_key_id("pq");
        let private_jwk = key_pair.to_jwk();
        let public_jwk = key_pair.public_key().to_jwk();
        let exported = value(&public_jwk);
        assert_eq!(exported["kty"], "AKP");
        assert_eq!(exported["alg"], "UOV-Is");
        assert_eq!(exported["use"], "sig");
        assert_eq!(exported["kid"], "pq");
        assert!(exported.get("priv").is_none());

        let restored = UOVIsKeyPair::from_jwk(&private_jwk).unwrap();
        let mut public_key = UOVIsPublicKey::from_jwk(&public_jwk).unwrap();
        assert_eq!(restored.to_jwk(), private_jwk);
        assert_eq!(public_key.to_jwk(), public_jwk);
        assert_eq!(restored.jwk_thumbprint(), public_key.jwk_thumbprint());

        let token = restored
            .sign(Claims::create(coarsetime::Duration::from_hours(1)))
            .unwrap();
        public_key
            .verify_token::<NoCustomClaims>(&token, None)
            .unwrap();
        let other_pk = vec![0x5a; UOV_IS.public_key_len()];
        assert!(matches!(
            error_of(
                UOVIsPublicKey::from_bytes(&other_pk)
                    .unwrap()
                    .verify_token::<NoCustomClaims>(&token, None)
            ),
            JWTError::InvalidSignature
        ));

        let key_id = public_key.create_key_id().to_string();
        assert_eq!(
            key_id,
            URL_SAFE_NO_PAD.encode(hmac_sha256::Hash::hash(&public_key.to_bytes()))
        );
    }
}
