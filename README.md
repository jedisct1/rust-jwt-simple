[![GitHub CI](https://github.com/jedisct1/rust-jwt-simple/workflows/Rust/badge.svg)](https://github.com/jedisct1/rust-jwt-simple/actions)
[![Docs.rs](https://docs.rs/jwt-simple/badge.svg)](https://docs.rs/jwt-simple/)
[![crates.io](https://img.shields.io/crates/v/jwt-simple.svg)](https://crates.io/crates/jwt-simple)

<!-- @import "[TOC]" {cmd="toc" depthFrom=1 depthTo=6 orderedList=false} -->

<!-- code_chunk_output -->

- [JWT-Simple](#jwt-simple)
  - [Using jwt-simple](#using-jwt-simple)
  - [JWT authentication with symmetric keys (`HS*` algorithms)](#jwt-authentication-with-symmetric-keys-hs-algorithms)
    - [Creating a shared key and a JWT](#creating-a-shared-key-and-a-jwt)
    - [Verifying a JWT](#verifying-a-jwt)
  - [JWT signatures with asymmetric keys (`RS*`, `PS*`, `ES*`, `EdDSA` and `ML-DSA` algorithms)](#jwt-signatures-with-asymmetric-keys-rs-ps-es-eddsa-and-ml-dsa-algorithms)
    - [Creating a key pair and signing a JWT](#creating-a-key-pair-and-signing-a-jwt)
      - [ES256](#es256)
      - [ES384](#es384)
      - [ML-DSA](#ml-dsa)
      - [FN-DSA](#fn-dsa)
      - [UOV](#uov)
  - [JWT encryption with JWE](#jwt-encryption-with-jwe)
    - [RSA-OAEP key management](#rsa-oaep-key-management)
    - [AES Key Wrap](#aes-key-wrap)
    - [ECDH-ES key agreement](#ecdh-es-key-agreement)
    - [Encryption with X25519](#encryption-with-x25519)
  - [JSON Web Keys (JWK)](#json-web-keys-jwk)
  - [Advanced JWT usage](#advanced-jwt-usage)
    - [Custom JWT claims](#custom-jwt-claims)
    - [Reading JWT metadata before verification](#reading-jwt-metadata-before-verification)
    - [JWT key identifiers](#jwt-key-identifiers)
    - [Mitigating JWT replay attacks](#mitigating-jwt-replay-attacks)
    - [Salted keys](#salted-keys)
    - [Setting JWT header options](#setting-jwt-header-options)
    - [Validating JWT content and signature types](#validating-jwt-content-and-signature-types)
  - [Working around compilation issues with the `boring` crate](#working-around-compilation-issues-with-the-boring-crate)
  - [Faster and safer crypto on WASI with WASI-Crypto](#faster-and-safer-crypto-on-wasi-with-wasi-crypto)
  - [Usage in Web browsers](#usage-in-web-browsers)
  - [Why yet another JWT crate](#why-yet-another-jwt-crate)

<!-- /code_chunk_output -->

# JWT-Simple

`jwt-simple` is a Rust library for creating and verifying JWT (JSON Web Token) authentication tokens.
It supports signing with JWS, encryption with JWE, and custom claims, while avoiding common JWT security pitfalls.

`jwt-simple` is unopinionated and supports all commonly deployed authentication and signature algorithms:

| JWT algorithm name | Description                           |
| ------------------ | ------------------------------------- |
| `HS256`            | HMAC-SHA-256                          |
| `HS384`            | HMAC-SHA-384                          |
| `HS512`            | HMAC-SHA-512                          |
| `BLAKE2B`          | BLAKE2B-256                           |
| `RS256`            | RSA with PKCS#1v1.5 padding / SHA-256 |
| `RS384`            | RSA with PKCS#1v1.5 padding / SHA-384 |
| `RS512`            | RSA with PKCS#1v1.5 padding / SHA-512 |
| `PS256`            | RSA with PSS padding / SHA-256        |
| `PS384`            | RSA with PSS padding / SHA-384        |
| `PS512`            | RSA with PSS padding / SHA-512        |
| `ES256`            | ECDSA over p256 / SHA-256             |
| `ES384`            | ECDSA over p384 / SHA-384             |
| `ES256K`           | ECDSA over secp256k1 / SHA-256        |
| `EdDSA`            | Ed25519                               |
| `ML-DSA-44`        | ML-DSA-44 (FIPS 204, post-quantum)    |
| `ML-DSA-65`        | ML-DSA-65 (FIPS 204, post-quantum)    |
| `ML-DSA-87`        | ML-DSA-87 (FIPS 204, post-quantum)    |
| `FN-DSA-512`       | FN-DSA-512 (Falcon, post-quantum)     |
| `UOV-Is`           | uov-Is (multivariate, post-quantum)   |

JWE (JSON Web Encryption) is also supported with the following key management algorithms:

| JWE algorithm name | Description                                  |
| ------------------ | -------------------------------------------- |
| `RSA-OAEP`         | RSA with OAEP using SHA-1 (not recommended)  |
| `A256KW`           | AES-256 Key Wrap                             |
| `A128KW`           | AES-128 Key Wrap                             |
| `ECDH-ES+A256KW`   | ECDH (P-256 or X25519) with AES-256 Key Wrap |
| `ECDH-ES+A128KW`   | ECDH (P-256 or X25519) with AES-128 Key Wrap |

Content encryption uses AES-GCM (A256GCM or A128GCM).

`jwt-simple` can be compiled out of the box to WebAssembly/WASI. It is fully compatible with Fastly _Compute_ service. On WASI runtimes that support it, the [`wasi-crypto` feature](#faster-and-safer-crypto-on-wasi-with-wasi-crypto) offloads RSA and AES-GCM operations to the host, making them both much faster and safer against side-channel attacks.

The claims in a signed JWT are Base64url-encoded and can be read without a key.
Use JWE when the claims must be encrypted.

## Using jwt-simple

`cargo.toml`:

```toml
[dependencies]
jwt-simple = "0.13"
```

Rust:

```rust
use jwt_simple::prelude::*;
```

Errors are returned as `jwt_simple::Error` values (alias for the `Error` type of the `anyhow` crate).

## JWT authentication with symmetric keys (`HS*` algorithms)

Authentication schemes use the same key for creating and verifying tokens. In other words, both parties need to ultimately trust each other, or else the verifier could also create arbitrary tokens.

### Creating a shared key and a JWT

Key creation:

```rust
use jwt_simple::prelude::*;

// create a new key for the `HS256` JWT algorithm
let key = HS256Key::generate();
```

A key can be exported as bytes with `key.to_bytes()`, and restored with `HS256Key::from_bytes()`.

Token creation:

```rust
// create claims valid for 2 hours
let claims = Claims::create(Duration::from_hours(2));
let jwt = key.authenticate(claims)?;
```

-> Done!

### Verifying a JWT

```rust
let claims = key.verify_token::<NoCustomClaims>(&jwt, None)?;
```

-> Done! No additional steps required.

Key expiration, start time, authentication tags, etc. are automatically verified. The function fails with `JWTError::InvalidAuthenticationTag` if the authentication tag is invalid for the given key.

The full set of claims can be inspected in the `claims` object if necessary. `NoCustomClaims` means that only the standard set of claims is used by the application, but application-defined claims can also be supported.

Extra verification steps can optionally be enabled via the `VerificationOptions` structure:

```rust
let mut options = VerificationOptions::default();
// Accept tokens that will only be valid in the future
options.accept_future = true;
// Accept tokens even if they have expired up to 15 minutes after the deadline,
// and/or they will be valid within 15 minutes.
// Note that 15 minutes is the default, since it is very common for clocks to be slightly off.
options.time_tolerance = Some(Duration::from_mins(15));
// Reject tokens if they were issued more than 1 hour ago
options.max_validity = Some(Duration::from_hours(1));
// Reject tokens if they don't include an issuer from that set
options.allowed_issuers = Some(HashSet::from_strings(&["example app"]));
// Reject tokens larger than what the application expects (the default limit is 1 MB)
options.max_token_length = Some(4096);

// see the documentation for the full list of available options

let claims = key.verify_token::<NoCustomClaims>(&jwt, Some(options))?;
```

Note that `allowed_issuers` and `allowed_audiences` are not strings, but sets of strings (using the `HashSet` type from the Rust standard library), as the application can allow multiple values.

## JWT signatures with asymmetric keys (`RS*`, `PS*`, `ES*`, `EdDSA` and `ML-DSA` algorithms)

A signature requires a key pair: a secret key used to create tokens, and a public key, that can only verify them.

Always use a signature scheme if both parties do not ultimately trust each other, such as tokens exchanged between clients and API providers.

### Creating a key pair and signing a JWT

Key creation:

#### ES256

```rust
use jwt_simple::prelude::*;

// create a new key pair for the `ES256` JWT algorithm
let key_pair = ES256KeyPair::generate();

// a public key can be extracted from a key pair:
let public_key = key_pair.public_key();
```

#### ES384

```rust
use jwt_simple::prelude::*;

// create a new key pair for the `ES384` JWT algorithm
let key_pair = ES384KeyPair::generate();

// a public key can be extracted from a key pair:
let public_key = key_pair.public_key();
```

#### ML-DSA

ML-DSA is a post-quantum signature scheme (FIPS 204). Signing and verification are fast, but public keys and signatures are much larger than their classical counterparts.

```rust
use jwt_simple::prelude::*;

// create a new key pair for the `ML-DSA-44` JWT algorithm
let key_pair = MLDSA44KeyPair::generate();

// a public key can be extracted from a key pair:
let public_key = key_pair.public_key();
```

`MLDSA65KeyPair` and `MLDSA87KeyPair` are also available, for the `ML-DSA-65` and `ML-DSA-87` algorithms. ML-DSA-44 is the recommended choice: its security level is good enough for all practical purposes, and it is much faster than the other variants.

#### FN-DSA

FN-DSA is the upcoming NIST standard (FIPS 206) based on Falcon, another post-quantum signature scheme.
Its signatures are much smaller than ML-DSA's: 666 bytes for FN-DSA-512, instead of 2420 bytes for ML-DSA-44.

Support for it requires the `fn-dsa` Cargo feature:

```toml
[dependencies]
jwt-simple = { version = "0.15", features = ["fn-dsa"] }
```

```rust
use jwt_simple::prelude::*;

// create a new key pair for the `FN-DSA-512` JWT algorithm
let key_pair = FNDSA512KeyPair::generate();

// a public key can be extracted from a key pair:
let public_key = key_pair.public_key();
```

FIPS 206 hasn't been published yet.
Keys and signatures use the encodings of the `fn-dsa` crate, which follows what the standard is expected to contain.
They don't interoperate with Falcon (round 3) implementations or with the examples of the current JOSE draft, and they may change in a future version.

And signing (not verification) is much slower on WebAssembly, where floating-point operations are emulated.

#### UOV

UOV is another post-quantum signature scheme, with high performance and tiny signatures: 96 bytes for uov-Is, instead of 2420 bytes for ML-DSA-44.

The catch is the public key, which takes 412,160 bytes, or 66,576 bytes once compressed.

Support for it requires the `uov` Cargo feature:

```toml
[dependencies]
jwt-simple = { version = "0.15", features = ["uov"] }
```

On WebAssembly, it needs a runtime with SIMD support.

```rust
use jwt_simple::prelude::*;

// create a new key pair for the `UOV-Is` JWT algorithm
let key_pair = UOVIsKeyPair::generate();

// a public key can be extracted from a key pair:
let public_key = key_pair.public_key();

// it can also be exported in a compressed format, and loaded the usual way:
let compressed = key_pair.compressed_public_key();
let public_key = UOVIsPublicKey::from_bytes(&compressed)?;
```

JSON Web Keys always include the full public key.

UOV isn't standardized yet, and no JOSE identifier has been registered for it, so the `UOV-Is` name and the key formats may change.

A key pair is serialized as its 32-byte seed (`to_bytes()`/`from_bytes()`), and a public key as its raw representation.

Keys can be exported as bytes for later reuse, and imported from bytes or, for RSA, from individual parameters, DER-encoded data or PEM-encoded data.
These keys can also be saved and loaded as [JSON Web Keys](#json-web-keys-jwk).

RSA key pair creation, using OpenSSL and PEM importation of the secret key:

```sh
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -outform PEM -pubout -out public.pem
```

```rust
let key_pair = RS384KeyPair::from_pem(private_pem_file_content)?;
let public_key = RS384PublicKey::from_pem(public_pem_file_content)?;
```

RSA keys must be between 2048 and 4096 bits long.
Invalid or unsupported keys are rejected when loaded.

Token creation and verification work the same way as with `HS*` algorithms, except that tokens are created with a key pair, and verified using the corresponding public key.

Token creation:

```rust
// create claims valid for 2 hours
let claims = Claims::create(Duration::from_hours(2));
let jwt = key_pair.sign(claims)?;
```

Token verification:

```rust
let claims = public_key.verify_token::<NoCustomClaims>(&jwt, None)?;
```

Available verification options are identical to the ones used with symmetric algorithms.

## JWT encryption with JWE

While JWT signatures provide authenticity (verifying who created the token), JWE provides confidentiality by encrypting the token content. Use JWE when the claims contain sensitive data that should not be visible to intermediaries.

Decryption alone does not tell you who created a token.
What it proves depends on the key management mode:

| Mode                               | Successful decryption proves       |
| ---------------------------------- | ---------------------------------- |
| `A128KW`, `A256KW`                 | The sender knows the shared secret |
| `RSA-OAEP`                         | Nothing about the sender           |
| `ECDH-ES+A128KW`, `ECDH-ES+A256KW` | Nothing about the sender           |

With `RSA-OAEP` and `ECDH-ES`, the encryption key is public.
Anyone holding it can mint a token that decrypts successfully, with any claims they want: a fresh expiration, the expected issuer, the right audience.
Claim validation runs after decryption, but in these modes every claim it checks was chosen by whoever built the token.
The AES-GCM tag protects the ciphertext against tampering; it does not authenticate the sender.

If the application needs to know who sent a token, it has to establish that itself.
Either use the AES key wrap modes, where producing a decryptable token requires the shared secret, or have the sender sign the data and verify that signature after decryption, for example by carrying a signed token in a custom claim.

### RSA-OAEP key management

RSA-OAEP uses asymmetric encryption: anyone with the public key can encrypt tokens, but only the private key holder can decrypt them.
This is anonymous encryption: a token that decrypts correctly can come from anyone holding the public key, so pair it with a signature check when the sender matters.

```rust
use jwt_simple::prelude::*;

// Generate a key pair (2048 bits minimum, 4096 recommended for high security)
let decryption_key = RsaOaepDecryptionKey::generate(2048)?;
let encryption_key = decryption_key.encryption_key();

// Encrypt a token
let claims = Claims::create(Duration::from_hours(1))
    .with_subject("user@example.com");
let jwt = encryption_key.encrypt(claims)?;

// Decrypt the token
let claims: JWTClaims<NoCustomClaims> = decryption_key.decrypt_token(&jwt, None)?;
```

Keys can be exported and imported using PEM or DER formats, similar to RSA signature keys.

### AES Key Wrap

For symmetric encryption where the same key is used for both encryption and decryption:

```rust
use jwt_simple::prelude::*;

// Generate a 256-bit key
let key = A256KWKey::generate();

// Or create from existing bytes
let key = A256KWKey::from_bytes(&raw_key_bytes)?;

// Encrypt
let claims = Claims::create(Duration::from_hours(1));
let jwt = key.encrypt(claims)?;

// Decrypt
let claims: JWTClaims<NoCustomClaims> = key.decrypt_token(&jwt, None)?;
```

`A128KWKey` is also available for 128-bit keys.

### ECDH-ES key agreement

ECDH-ES uses elliptic curve Diffie-Hellman for key agreement. Like RSA-OAEP, it uses asymmetric keys but is more efficient.
It is anonymous in the same way: decryption does not authenticate the sender.

```rust
use jwt_simple::prelude::*;

// Generate a key pair
let decryption_key = EcdhEsA256KWDecryptionKey::generate();
let encryption_key = decryption_key.encryption_key();

// Encrypt
let claims = Claims::create(Duration::from_hours(1));
let jwt = encryption_key.encrypt(claims)?;

// Decrypt
let claims: JWTClaims<NoCustomClaims> = decryption_key.decrypt_token(&jwt, None)?;
```

### Encryption with X25519

To use X25519 with the example above, create the key with:

```rust
let decryption_key = X25519EcdhEsA256KWDecryptionKey::generate();
```

`X25519EcdhEsA128KWDecryptionKey` is also available for `ECDH-ES+A128KW`.
Keys can be saved and loaded as bytes, DER, PEM or [JWK](#json-web-keys-jwk).

JWE tokens support the same claim types and custom claims as JWT signatures. Decryption options allow validating claims, requiring specific key IDs, and limiting token size.

## JSON Web Keys (JWK)

JWK is a JSON format for storing and sharing keys.
Use `to_jwk()` to export a key and `from_jwk()` to load one:

```rust
use jwt_simple::prelude::*;

let key_pair = ES256KeyPair::generate().with_key_id("2026-09");

// Publish the public key.
let public_jwk = key_pair.public_key().to_jwk();

// Load it on the verifier side.
let public_key = ES256PublicKey::from_jwk(&public_jwk)?;

// Keep this private.
let private_jwk = key_pair.to_jwk();
let key_pair = ES256KeyPair::from_jwk(&private_jwk)?;
```

These methods work with all public keys and key pairs, including encryption keys.
Shared secret keys do not support JWK.

Exporting a key pair or a decryption key includes the private key, so keep that
output secret.
Use `public_key().to_jwk()` or `encryption_key().to_jwk()` to share only the public key.

When loading a key from another service, use the key type that service expects,
such as `RS256PublicKey`.
If it provides a key set, select the entry you trust and pass that entry to `from_jwk()`.
The library checks that the key is valid for that type.
See the [API documentation](https://docs.rs/jwt-simple/) for the full import rules.

`jwk_thumbprint()` creates a stable identifier for a key that other libraries can
compute too.
Use it as the key ID when sharing keys between applications:

```rust
let thumbprint = key_pair.jwk_thumbprint();
let key_pair = key_pair.with_key_id(&thumbprint);
```

## Advanced JWT usage

### Custom JWT claims

Claim objects support all the standard claims by default, and they can be set directly or via convenient helpers:

```rust
let claims = Claims::create(Duration::from_hours(2)).
    with_issuer("Example issuer").with_subject("Example subject");
```

But application-defined claims can also be used. These simply have to be present in a serializable type (this requires the `serde` crate):

```rust
#[derive(Serialize, Deserialize)]
struct MyAdditionalData {
   user_is_admin: bool,
   user_country: String,
}
let my_additional_data = MyAdditionalData {
   user_is_admin: false,
   user_country: "FR".to_string(),
};
```

Claim creation with custom data:

```rust
let claims = Claims::with_custom_claims(my_additional_data, Duration::from_secs(30));
```

Claim verification with custom data. Note the presence of the custom data type:

```rust
let claims = public_key.verify_token::<MyAdditionalData>(&jwt, None)?;
let user_is_admin = claims.custom.user_is_admin;
```

### Reading JWT metadata before verification

Properties such as the key identifier can be useful prior to tag or signature verification in order to pick the right key out of a set.

```rust
let metadata = Token::decode_metadata(&jwt)?;
let key_id = metadata.key_id();
let algorithm = metadata.algorithm();
// all other standard properties are also accessible
```

**IMPORTANT:** neither the key ID nor the algorithm can be trusted. This is an unfixable design flaw of the JWT standard.

As a result, `algorithm` should be used only for debugging purposes, and never to select a key type.
Similarly, `key_id` should be used only to select a key in a set of keys made for the same algorithm.

At the bare minimum, verification using `HS*` must be prohibited if a signature scheme was originally used to create the token.

### JWT key identifiers

Key identifiers indicate to verifiers what public key (or shared key) should be used for verification.
They can be attached at any time to existing shared keys, key pairs and public keys:

```rust
let public_key_with_id = public_key.with_key_id(&"unique key identifier");
```

Instead of delegating this to applications, `jwt-simple` can also create such an identifier for an existing key:

```rust
let key_id = public_key.create_key_id();
```

This creates a text-encoded identifier for the key, attaches it, and returns it.

For an identifier that other libraries can compute too, use `jwk_thumbprint()` as
shown in the [JWK example](#json-web-keys-jwk).

If an identifier has been attached to a shared key or a key pair, tokens created with them will include it.

### Mitigating JWT replay attacks

`jwt-simple` includes mechanisms to mitigate replay attacks:

- Nonces can be created and attached to new tokens using the `create_nonce()` claim function. The verification procedure can later reject any token that doesn't include the expected nonce (`required_nonce` verification option).
- The verification procedure can reject tokens created too long ago, no matter what their expiration date is. This prevents tokens from malicious (or compromised) signers from being used for too long.
- The verification procedure can reject tokens created before a date. For a given user, the date of the last successful authentication can be stored in a database, and used later along with this option to reject older (replayed) tokens.

### Salted keys

Symmetric keys, such as the ones used with the `HS256`, `HS384`, `HS512` and `BLAKE2B` algorithms, are simple and fast, but have a major downside: signature and verification use the exact same key. Therefore, an adversary having access to the verifier key can forge arbitrary, valid tokens.

Salted keys mitigate this issue in the following way:

- A random signer salt is created and attached to the shared key. This salt is meant to be known only by the signer.
- Another salt is computed from the signer salt and is meant to be used for verification.
- The verifier salt is used to verify the signer salt, which is included in tokens in the `salt` JWT header.

If the verifier has access to tokens, it can forge arbitrary tokens. But given only the verification code and keys, this is impossible. This greatly improves the security of symmetric keys used for verification on 3rd party servers, such as CDNs.

A salt binds to a key, and can be of any length. The `generate_with_salt()` function generates both a random symmetric key, and a 32-byte salt.

Example usage:

```rust
// Create a random key and a signer salt
let key = HS256Key::generate_with_salt();
let claims = Claims::create(Duration::from_secs(86400));
let jwt = key.authenticate(claims).unwrap();
```

A salt is a `Salt` enum, because it can be either a salt for signing, or a salt for verification.
It can be saved and restored:

```rust
// Get the salt
let salt = key.salt();
// Attach an existing salt to a key
key.attach_salt(salt)?;
```

Given a signer salt, the corresponding verifier salt can be computed:

```rust
// Compute the verifier salt, given a signer salt
let verifier_salt = key.verifier_salt()?;
```

The verifier salt doesn't have to be secret, and can even be hard-coded in the verification code.

Verification:

```rust
let verifier_salt = Salt::Verifier(verifier_salt_bytes);
key.attach_salt(verifier_salt)?;
let claims = key.verify_token::<NoCustomClaims>(&jwt, None)?;
```

### Setting JWT header options

It is possible to change the content type (`cty`) and signature type (`typ`) fields of a signed JWT by using the `sign_with_options`/`authenticate_with_options` functions and passing in a `HeaderOptions` struct:

``` rust
let options = HeaderOptions {
   content_type: Some("foo".into()),
   signature_type: Some("foo+JWT".into()),
   ..Default::default()
};
key_pair.sign_with_options(claims, &options).unwrap();
```

By default, generated JWTs will have a signature type field containing the string "JWT", and the content type field will not be present.

### Validating JWT content and signature types

By default, `jwt_simple` ignores the `content_type` field when doing validation, and checks `signature_type` to ensure it is either exactly `JWT` or ends in `+JWT`, case insensitive, if it is present. Both fields may instead be case-insensitively compared against an expected string:

```rust
options.required_signature_type = Some("JWT".into());
options.required_content_type = Some("foo+jwt".into());
```

## Working around compilation issues with the `boring` crate

As a temporary workaround for portability issues with one of the dependencies (the `boring` crate), this library can be compiled to use only Rust implementations.

In order to do so, import the crate with `default-features = false, features = ["pure-rust"]` in your Cargo configuration.

Do not do it unconditionally. Consider this unsupported. This is only required for very specific setups and targets, and only until issues with the `boring` crate have been solved. The way to configure this in Cargo may also change in future versions.

Static builds targeting the `musl` library don't require that workaround. Just use [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild) to build your project.

## Faster and safer crypto on WASI with WASI-Crypto

Running cryptography as a pure-Rust WebAssembly module has two problems, and they are easy to underestimate.

The first is speed. Everything is interpreted or JITed, with no access to the CPU's AES or big-integer instructions, and RSA in particular becomes painful: generating a 2048-bit key can take the better part of a minute.

The second, and more important, is side channels. A sandboxed module has no control over how it is scheduled or how the host's caches behave, and the constant-time properties that a crypto library carefully maintains in native code are easily lost once it is compiled down to WebAssembly and JITed. A software AES that falls back to table lookups, or a big-integer routine whose timing depends on secret bits, leaks through exactly the channels the sandbox cannot close.

[WASI-Crypto](https://github.com/WebAssembly/wasi-crypto) addresses both. It is a proposed WASI interface that lets a WebAssembly module hand cryptographic work to the host, which runs it with a real, optimized, constant-time implementation, backed by hardware AES and vetted big-integer code. The module never touches the secret-dependent operations itself, so it cannot leak them.

Enable it when building for `wasm32-wasip1`:

```toml
[dependencies]
jwt-simple = { version = "0.13", features = ["wasi-crypto"] }
```

```sh
cargo build --target wasm32-wasip1 --features wasi-crypto
```

The feature only has an effect on `wasm32-wasip1`, and only when the host provides the interface. On every other target it is a no-op, so it is safe to leave enabled in a cross-platform build.

What gets offloaded to the host:

- RSA key generation, signing and verification, for the `RS*` and `PS*` algorithms
- The AES-GCM content encryption used by JWE tokens

Operations the host doesn't expose keep using the in-module Rust code, and if the runtime has no WASI-Crypto support at all, everything transparently falls back to pure Rust. You never get a runtime error for asking.

Median times for the same RSA-2048 (`RS256`) operations, both builds AOT-compiled and run under [WasmEdge](https://wasmedge.org/) 0.17 with its `wasi_crypto` plugin:

| Operation      | Pure Rust | WASI-Crypto | Speedup |
| -------------- | --------: | ----------: | ------: |
| Key generation | ~45–140 s |      ~80 ms |  ~1000x |
| Signing        |    ~2.2 s |      ~21 ms |   ~100x |
| Verification   |   ~240 ms |     ~1.6 ms |   ~150x |

## Usage in Web browsers

The `wasm32-freestanding` target (still sometimes called `wasm32-unknown-unknown` in Rust) is supported (as in "it compiles").

However, using a native JavaScript implementation is highly recommended instead. There are high-quality JWT implementations in JavaScript, leveraging the WebCrypto API, that provide better performance and security guarantees than a WebAssembly module.

## Why yet another JWT crate

This crate is not an endorsement of JWT. JWT is [an awful design](https://tools.ietf.org/html/rfc8725), and one of the many examples that "but this is a standard" doesn't necessarily mean that it is good.

I would highly recommend [PASETO](https://github.com/paragonie/paseto) or [Biscuit](https://github.com/eclipse-biscuit/biscuit) instead if you control both token creation and verification.

However, JWT is still widely used in the industry, and remains absolutely mandatory to communicate with popular APIs.

This crate was designed to:

- Be simple to use, even for people who are new to Rust
- Avoid common JWT API pitfalls
- Support features widely in use. I'd love to limit the algorithm choices to Ed25519, but other methods are required to connect to existing APIs, so we provide them (with the exception of the `None` signature method for obvious reasons).
- Minimize code complexity and external dependencies
- Automatically perform common tasks to prevent misuse. Signature verification and claims validation happen automatically instead of relying on applications.
- Still allow power users to access everything JWT tokens include if they really need to
- Work out of the box in a WebAssembly environment, so that it can be used in function-as-a-service platforms.
