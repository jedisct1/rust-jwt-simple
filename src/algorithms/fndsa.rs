use base64_turbo::URL_SAFE_NO_PAD;
use ct_codecs::{Base64UrlSafeNoPadding, Encoder}; // constant-time, for private keys
use serde::{de::DeserializeOwned, Serialize};
use superboring::fndsa::{Algorithm, FnDsaPrivateKey, FnDsaPublicKey};
use zeroize::Zeroizing;

use crate::algorithms::jwk::{
    decode_fixed, decode_secret, thumbprint, Jwk, JwkDescriptor, JwkMembers, KeyRole, KeyType,
};
use crate::claims::*;
use crate::common::*;
use crate::error::*;
use crate::jwt_header::*;
use crate::token::*;

fn fndsa_jwk_descriptor(alg: &'static str, role: KeyRole) -> JwkDescriptor {
    JwkDescriptor::new(KeyType::Akp, None, alg, role)
}

#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct FNDSAPublicKey(FnDsaPublicKey);

impl AsRef<FnDsaPublicKey> for FNDSAPublicKey {
    fn as_ref(&self) -> &FnDsaPublicKey {
        &self.0
    }
}

impl FNDSAPublicKey {
    pub fn from_bytes(algorithm: Algorithm, raw: &[u8]) -> Result<Self, Error> {
        let fndsa_pk = FnDsaPublicKey::from_slice(algorithm, raw);
        Ok(FNDSAPublicKey(
            fndsa_pk.map_err(|_| JWTError::InvalidPublicKey)?,
        ))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().expect("failed to serialize public key")
    }

    pub(crate) fn from_jwk(
        jwk: &str,
        alg: &'static str,
        algorithm: Algorithm,
    ) -> Result<(Self, Option<String>), Error> {
        let jwk = Jwk::parse(jwk, &fndsa_jwk_descriptor(alg, KeyRole::SignaturePublic))?;
        let raw = decode_fixed(jwk.public(), algorithm.public_key_bytes())
            .ok_or(JWTError::InvalidPublicKey)?;
        Ok((
            Self::from_bytes(algorithm, &raw)?,
            jwk.kid().map(Into::into),
        ))
    }

    pub(crate) fn to_jwk(&self, alg: &'static str, key_id: Option<&str>) -> String {
        let public = URL_SAFE_NO_PAD.encode(self.to_bytes());
        let members = JwkMembers {
            public: Some(&public),
            ..Default::default()
        };
        fndsa_jwk_descriptor(alg, KeyRole::SignaturePublic).export(members, key_id)
    }

    pub(crate) fn jwk_thumbprint(&self, alg: &str) -> String {
        thumbprint(&[
            ("alg", alg),
            ("kty", "AKP"),
            ("pub", &URL_SAFE_NO_PAD.encode(self.to_bytes())),
        ])
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct FNDSAKeyPair {
    fndsa_sk: FnDsaPrivateKey,
    metadata: Option<KeyMetadata>,
}

impl std::fmt::Debug for FNDSAKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PKey")
            .field("algorithm", &"FN-DSA")
            .finish()
    }
}

impl AsRef<FnDsaPrivateKey> for FNDSAKeyPair {
    fn as_ref(&self) -> &FnDsaPrivateKey {
        &self.fndsa_sk
    }
}

impl FNDSAKeyPair {
    /// The raw representation of an FN-DSA key pair is its private key, in the format used by the `fn-dsa` crate.
    /// That format may still change, since FIPS 206 isn't out yet.
    pub fn from_bytes(algorithm: Algorithm, raw: &[u8]) -> Result<Self, Error> {
        let fndsa_sk =
            FnDsaPrivateKey::from_slice(algorithm, raw).map_err(|_| JWTError::InvalidKeyPair)?;
        Ok(FNDSAKeyPair {
            fndsa_sk,
            metadata: None,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.fndsa_sk.as_bytes().to_vec()
    }

    pub fn public_key(&self) -> FNDSAPublicKey {
        let fndsa_pk = self
            .fndsa_sk
            .public_key()
            .expect("failed to create public key");
        FNDSAPublicKey(fndsa_pk)
    }

    pub fn generate(algorithm: Algorithm) -> Self {
        let (_, fndsa_sk) =
            FnDsaPrivateKey::generate(algorithm).expect("failed to generate key pair");
        FNDSAKeyPair {
            fndsa_sk,
            metadata: None,
        }
    }

    pub(crate) fn from_jwk(
        jwk: &str,
        alg: &'static str,
        algorithm: Algorithm,
    ) -> Result<(Self, Option<String>), Error> {
        let jwk = Jwk::parse(jwk, &fndsa_jwk_descriptor(alg, KeyRole::SignaturePrivate))?;
        let sk = decode_secret(jwk.private(), algorithm.private_key_bytes())
            .ok_or(JWTError::InvalidKeyPair)?;
        let key_pair = Self::from_bytes(algorithm, &sk)?;
        ensure!(
            jwk.public() == URL_SAFE_NO_PAD.encode(key_pair.public_key().to_bytes()),
            JWTError::InvalidKeyPair
        );
        Ok((key_pair, jwk.kid().map(Into::into)))
    }

    pub(crate) fn to_jwk(&self, alg: &'static str, key_id: Option<&str>) -> String {
        let public = URL_SAFE_NO_PAD.encode(self.public_key().to_bytes());
        let private = Zeroizing::new(
            Base64UrlSafeNoPadding::encode_to_string(self.fndsa_sk.as_bytes()).unwrap(),
        );
        let members = JwkMembers {
            public: Some(&public),
            private: Some(&private),
            ..Default::default()
        };
        fndsa_jwk_descriptor(alg, KeyRole::SignaturePrivate).export(members, key_id)
    }
}

pub trait FNDSAKeyPairLike {
    fn jwt_alg_name() -> &'static str;
    fn key_pair(&self) -> &FNDSAKeyPair;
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
            let signature = self.key_pair().as_ref().sign(authenticated.as_bytes())?;
            Ok(signature)
        })
    }
}

pub trait FNDSAPublicKeyLike {
    fn jwt_alg_name() -> &'static str;
    fn public_key(&self) -> &FNDSAPublicKey;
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
                    .as_ref()
                    .verify(authenticated.as_bytes(), signature)
                    .map_err(|_| JWTError::InvalidSignature)?;
                Ok(())
            },
            |_salt: Option<&[u8]>| Ok(()),
        )
    }

    fn create_key_id(&mut self) -> &str {
        self.set_key_id(
            URL_SAFE_NO_PAD.encode(hmac_sha256::Hash::hash(&self.public_key().to_bytes())),
        );
        self.key_id().as_ref().map(|x| x.as_str()).unwrap()
    }
}

#[derive(Clone)]
pub struct FNDSA512KeyPair {
    key_pair: FNDSAKeyPair,
    key_id: Option<String>,
}

impl std::fmt::Debug for FNDSA512KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PKey")
            .field("algorithm", &"FN-DSA-512")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct FNDSA512PublicKey {
    pk: FNDSAPublicKey,
    key_id: Option<String>,
}

impl FNDSAKeyPairLike for FNDSA512KeyPair {
    fn jwt_alg_name() -> &'static str {
        "FN-DSA-512"
    }

    fn key_pair(&self) -> &FNDSAKeyPair {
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

impl FNDSA512KeyPair {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        Ok(FNDSA512KeyPair {
            key_pair: FNDSAKeyPair::from_bytes(Algorithm::FnDsa512, raw)?,
            key_id: None,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.key_pair.to_bytes()
    }

    pub fn public_key(&self) -> FNDSA512PublicKey {
        FNDSA512PublicKey {
            pk: self.key_pair.public_key(),
            key_id: self.key_id.clone(),
        }
    }

    pub fn generate() -> Self {
        FNDSA512KeyPair {
            key_pair: FNDSAKeyPair::generate(Algorithm::FnDsa512),
            key_id: None,
        }
    }

    pub fn with_key_id(mut self, key_id: &str) -> Self {
        self.key_id = Some(key_id.to_string());
        self
    }

    /// Import a key pair from a private AKP JWK, with `alg: FN-DSA-512`.
    ///
    /// `priv` must contain the private key encoding used by `from_bytes()`.
    /// See [strict JWK validation](crate#strict-jwk-validation) for the other rules.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (key_pair, key_id) =
            FNDSAKeyPair::from_jwk(jwk, Self::jwt_alg_name(), Algorithm::FnDsa512)?;
        Ok(FNDSA512KeyPair { key_pair, key_id })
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
        self.key_pair
            .public_key()
            .jwk_thumbprint(Self::jwt_alg_name())
    }
}

impl FNDSAPublicKeyLike for FNDSA512PublicKey {
    fn jwt_alg_name() -> &'static str {
        "FN-DSA-512"
    }

    fn public_key(&self) -> &FNDSAPublicKey {
        &self.pk
    }

    fn key_id(&self) -> &Option<String> {
        &self.key_id
    }

    fn set_key_id(&mut self, key_id: String) {
        self.key_id = Some(key_id);
    }
}

impl FNDSA512PublicKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error> {
        Ok(FNDSA512PublicKey {
            pk: FNDSAPublicKey::from_bytes(Algorithm::FnDsa512, raw)?,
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

    /// Import a public key from an AKP JWK, with `alg: FN-DSA-512`.
    ///
    /// See [strict JWK validation](crate#strict-jwk-validation) for the rules.
    pub fn from_jwk(jwk: &str) -> Result<Self, Error> {
        let (pk, key_id) =
            FNDSAPublicKey::from_jwk(jwk, Self::jwt_alg_name(), Algorithm::FnDsa512)?;
        Ok(FNDSA512PublicKey { pk, key_id })
    }

    /// Export the public key as an AKP JWK, with `alg: FN-DSA-512` and `use: sig`.
    pub fn to_jwk(&self) -> String {
        self.pk.to_jwk(Self::jwt_alg_name(), self.key_id.as_deref())
    }

    /// The JWK thumbprint of the key, which includes its algorithm.
    pub fn jwk_thumbprint(&self) -> String {
        self.pk.jwk_thumbprint(Self::jwt_alg_name())
    }
}

#[cfg(test)]
mod jwk_tests {
    use super::*;
    use crate::algorithms::jwk_test_vectors;
    use crate::algorithms::test_util::{error_of, json as value, with, without};
    use crate::algorithms::MLDSA44KeyPair;

    #[test]
    fn pinned_vector() {
        let vector = value(jwk_test_vectors::FNDSA512_JOSE);
        let private_jwk = vector["jwk"].to_string();
        let kid = vector["jwk"]["kid"].as_str().unwrap();
        let key_pair = FNDSA512KeyPair::from_jwk(&private_jwk).unwrap();
        assert_eq!(key_pair.key_id.as_deref(), Some(kid));
        assert_eq!(key_pair.jwk_thumbprint(), kid);
        assert_eq!(value(&key_pair.to_jwk()), vector["jwk"]);

        let public_key = FNDSA512PublicKey::from_jwk(&without(&private_jwk, &["priv"])).unwrap();
        assert_eq!(public_key.jwk_thumbprint(), kid);
        assert_eq!(key_pair.public_key().to_bytes(), public_key.to_bytes());

        // The token was issued at 1796826203, and is valid for an hour.
        let options = VerificationOptions {
            artificial_time: Some(coarsetime::Duration::from_secs(1796826203)),
            ..Default::default()
        };
        public_key
            .verify_token::<NoCustomClaims>(vector["jws"].as_str().unwrap(), Some(options))
            .unwrap();
    }

    #[test]
    fn akp_keys_require_their_algorithm() {
        let key_pair = FNDSA512KeyPair::generate();
        let private_jwk = key_pair.to_jwk();
        let public_jwk = key_pair.public_key().to_jwk();
        let pk = key_pair.public_key().to_bytes();
        let out_of_range = [&pk[..1], &vec![0xff; pk.len() - 1]].concat();
        for jwk in [
            with(
                &public_jwk,
                "pub",
                URL_SAFE_NO_PAD.encode(&out_of_range).into(),
            ),
            without(&public_jwk, &["alg"]),
            with(&public_jwk, "alg", "FN-DSA-512 ".into()),
            with(&public_jwk, "alg", "ML-DSA-44".into()),
            with(&public_jwk, "alg", serde_json::Value::Null),
            with(&public_jwk, "crv", "Ed25519".into()),
            with(&public_jwk, "x", "AAAA".into()),
            with(&public_jwk, "priv", serde_json::Value::Null),
            with(&public_jwk, "use", "enc".into()),
            with(&public_jwk, "kty", "OKP".into()),
        ] {
            assert!(
                matches!(
                    error_of(FNDSA512PublicKey::from_jwk(&jwk)),
                    JWTError::InvalidPublicKey
                ),
                "{}",
                jwk
            );
        }
        assert!(matches!(
            error_of(FNDSA512KeyPair::from_jwk(&without(&private_jwk, &["alg"]))),
            JWTError::InvalidKeyPair
        ));

        // Changing `alg` must not let a key load as a different type.
        let mldsa_jwk = MLDSA44KeyPair::generate().to_jwk();
        assert!(FNDSA512KeyPair::from_jwk(&with(&mldsa_jwk, "alg", "FN-DSA-512".into())).is_err());
        assert!(MLDSA44KeyPair::from_jwk(&with(&private_jwk, "alg", "ML-DSA-44".into())).is_err());
    }

    #[test]
    fn private_key_must_match() {
        let key_pair = FNDSA512KeyPair::generate();
        let other = FNDSA512KeyPair::generate();
        let private_jwk = key_pair.to_jwk();
        let sk = key_pair.to_bytes();
        let with_private =
            |private: &[u8]| with(&private_jwk, "priv", URL_SAFE_NO_PAD.encode(private).into());
        let mut wrong_hash = sk.clone();
        *wrong_hash.last_mut().unwrap() ^= 1;
        let other_public = value(&other.to_jwk())["pub"].clone();
        for (case, jwk) in [
            ("short key", with_private(&sk[..sk.len() - 1])),
            ("long key", with_private(&[&sk[..], &[0]].concat())),
            ("no public key hash", with_private(&sk[..sk.len() - 64])),
            ("wrong public key hash", with_private(&wrong_hash)),
            ("empty", with_private(&[])),
            ("other private key", with_private(&other.to_bytes())),
            ("other public key", with(&private_jwk, "pub", other_public)),
            ("no public key", without(&private_jwk, &["pub"])),
        ] {
            assert!(
                matches!(
                    error_of(FNDSA512KeyPair::from_jwk(&jwk)),
                    JWTError::InvalidKeyPair
                ),
                "{}",
                case
            );
        }
    }

    #[test]
    fn round_trips() {
        let key_pair = FNDSA512KeyPair::generate().with_key_id("pq");
        let private_jwk = key_pair.to_jwk();
        let public_jwk = key_pair.public_key().to_jwk();
        let exported = value(&public_jwk);
        assert_eq!(exported["kty"], "AKP");
        assert_eq!(exported["alg"], "FN-DSA-512");
        assert_eq!(exported["use"], "sig");
        assert_eq!(exported["kid"], "pq");
        assert!(exported.get("priv").is_none());

        let restored = FNDSA512KeyPair::from_jwk(&private_jwk).unwrap();
        let public_key = FNDSA512PublicKey::from_jwk(&public_jwk).unwrap();
        assert_eq!(restored.to_jwk(), private_jwk);
        assert_eq!(public_key.to_jwk(), public_jwk);
        assert_eq!(restored.jwk_thumbprint(), public_key.jwk_thumbprint());
        let token = restored
            .sign(Claims::create(coarsetime::Duration::from_hours(1)))
            .unwrap();
        public_key
            .verify_token::<NoCustomClaims>(&token, None)
            .unwrap();
        let other_key = FNDSA512KeyPair::generate().public_key();
        assert!(matches!(
            error_of(other_key.verify_token::<NoCustomClaims>(&token, None)),
            JWTError::InvalidSignature
        ));

        let mut public_key = public_key;
        let key_id = public_key.create_key_id().to_string();
        let raw_hash = hmac_sha256::Hash::hash(&public_key.to_bytes());
        assert_eq!(key_id, URL_SAFE_NO_PAD.encode(raw_hash));
    }
}
