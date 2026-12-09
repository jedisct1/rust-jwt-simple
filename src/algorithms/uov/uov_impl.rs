//! UOV (Unbalanced Oil and Vinegar) signatures, classic variant.

use aes::Aes128;
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use core::hint::black_box;
use rand::CryptoRng;
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update};
use std::fmt;

const SEED_LEN: usize = 32;
const PK_SEED_LEN: usize = 16;
const SALT_LEN: usize = 16;

/// A UOV parameter set.
///
/// The field is GF(16), built with x^4+x+1, or GF(256), built with the AES polynomial x^8+x^4+x^3+x+1.
/// There are n variables and m equations, and m is also the number of oil variables.
#[derive(Debug, PartialEq, Eq)]
pub struct Params {
    pub name: &'static str,
    bits: usize,
    n: usize,
    m: usize,
}

/// uov-Is: GF(16), n = 160, m = 64 (NIST level 1).
pub static UOV_IS: Params = Params { name: "OV(16,160,64)-classic", bits: 4, n: 160, m: 64 };
/// uov-Ip: GF(256), n = 119, m = 45 (NIST level 1).
pub static UOV_IP: Params = Params { name: "OV(256,119,45)-classic", bits: 8, n: 119, m: 45 };
/// uov-III: GF(256), n = 193, m = 72 (NIST level 3).
pub static UOV_III: Params = Params { name: "OV(256,193,72)-classic", bits: 8, n: 193, m: 72 };
/// uov-V: GF(256), n = 259, m = 96 (NIST level 5).
pub static UOV_V: Params = Params { name: "OV(256,259,96)-classic", bits: 8, n: 259, m: 96 };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A key or signature doesn't have the right size for its parameter set.
    InvalidLength,
    /// The signature doesn't match the message and the public key.
    InvalidSignature,
    /// None of the 255 vinegar attempts gave an invertible system, which is astronomically unlikely with a real key.
    SigningFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidLength => "key or signature has the wrong length for this parameter set",
            Error::InvalidSignature => "signature doesn't match the message and public key",
            Error::SigningFailed => {
                "no invertible system after 255 vinegar attempts, so the secret key is probably corrupted"
            }
        })
    }
}

impl std::error::Error for Error {}

/// A public key: the quadratic forms P1, P2 and P3, in the reference layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    params: &'static Params,
    bytes: Vec<u8>,
}

/// A secret key, in the reference's expanded format, with everything signing needs already derived from the seed.
#[derive(Clone)]
pub struct SecretKey {
    params: &'static Params,
    bytes: Vec<u8>,
}

const fn tri_len(len: usize) -> usize {
    len * (len + 1) / 2
}

fn upper_triangle(len: usize) -> impl Iterator<Item = (usize, usize)> {
    (0..len).flat_map(move |i| (i..len).map(move |j| (i, j)))
}

/// Adds `a * v` to `acc` in GF(16) or GF(256), without branching on, indexing with, or multiplying secret data.
fn madd<const BITS: usize>(acc: &mut [u8], v: &[u8], a: u8) {
    debug_assert_eq!(acc.len(), v.len());
    let (lsb, poly) = if BITS == 4 {
        (0x1111_1111_1111_1111, 0x3333_3333_3333_3333)
    } else {
        (0x0101_0101_0101_0101, 0x1b1b_1b1b_1b1b_1b1b)
    };
    let top = lsb << (BITS - 1);
    let spread = |hi: u64| (hi << 1).wrapping_sub(hi >> (BITS - 1)); // top bit over the whole element
    let a = u64::from(black_box(a)); // a and the partial chunk are hidden, or LLVM may turn masks into branches
    let mut t = [(0..64).step_by(BITS).fold(0, |t, k| t | (a << k)); BITS]; // t[i] = a * x^i
    for i in 1..BITS {
        let hi = t[i - 1] & top;
        t[i] = ((t[i - 1] ^ hi) << 1) ^ (spread(hi) & poly);
    }
    let mul = |x: u64| (0..BITS).fold(0, |r, i| r ^ (t[i] & spread((x << (BITS - 1 - i)) & top)));

    let ((acc, acc_tail), (v, v_tail)) = (acc.as_chunks_mut(), v.as_chunks());
    for (acc, v) in acc.iter_mut().zip(v) {
        *acc = (u64::from_le_bytes(*acc) ^ mul(u64::from_le_bytes(*v))).to_le_bytes();
    }
    if !v_tail.is_empty() {
        let x = black_box(v_tail.iter().rev().fold(0, |x, &b| (x << 8) | u64::from(b)));
        acc_tail.iter_mut().zip(mul(x).to_le_bytes()).for_each(|(acc, r)| *acc ^= r);
    }
}

impl Params {
    const fn v(&self) -> usize {
        self.n - self.m
    }

    const fn bytes(&self, len: usize) -> usize {
        len * self.bits / 8
    }

    pub const fn public_key_len(&self) -> usize {
        self.bytes(self.m) * tri_len(self.n)
    }

    pub const fn secret_key_len(&self) -> usize {
        let (v, m) = (self.v(), self.m);
        SEED_LEN + self.bytes(v) * m + self.bytes(m) * (tri_len(v) + v * m)
    }

    /// Includes the salt.
    pub const fn signature_len(&self) -> usize {
        self.bytes(self.n) + SALT_LEN
    }

    fn madd(&self, acc: &mut [u8], v: &[u8], a: u8) {
        if self.bits == 4 { madd::<4>(acc, v, a) } else { madd::<8>(acc, v, a) }
    }

    fn mul(&self, a: u8, b: u8) -> u8 {
        let mut r = [0];
        self.madd(&mut r, &[b], a);
        r[0]
    }

    fn elem(&self, bytes: &[u8], i: usize) -> u8 {
        bytes[i * self.bits / 8] >> (i * self.bits % 8) & (0xff >> (8 - self.bits))
    }

    fn elems<'a>(&'a self, bytes: &'a [u8]) -> impl Iterator<Item = u8> + 'a {
        (0..bytes.len() * 8 / self.bits).map(move |i| self.elem(bytes, i))
    }

    pub fn keypair(&'static self, rng: &mut (impl CryptoRng + ?Sized)) -> (PublicKey, SecretKey) {
        let mut seed = [0; SEED_LEN];
        rng.fill_bytes(&mut seed);
        self.keypair_from_seed(&seed)
    }

    /// Derives a key pair from a 32-byte seed.
    pub fn keypair_from_seed(&'static self, seed: &[u8; SEED_LEN]) -> (PublicKey, SecretKey) {
        let (v, o, mb) = (self.v(), self.m, self.bytes(self.m));
        let h = Shake256::default().chain(seed).finalize_boxed(PK_SEED_LEN + self.bytes(v) * o);
        let (pk_seed, o_bytes) = h.split_first_chunk().unwrap();
        let o_mat = |k, j| self.elem(o_bytes, j * v + k); // O is stored column by column

        let p12_len = mb * (tri_len(v) + v * o);
        let mut pk = vec![0; p12_len.next_multiple_of(16)];
        let (blocks, _) = Array::slice_as_chunks_mut(&mut pk);
        for (ctr, block) in blocks.iter_mut().enumerate() {
            *block = (ctr as u128).to_be_bytes().into();
        }
        Aes128::new(pk_seed.into()).encrypt_blocks(blocks);
        pk.truncate(p12_len);
        let (p1, p2) = pk.split_at(mb * tri_len(v));

        // S = (P1 + P1^T) * O + P2 and a = P1 * O + P2.
        // P1's diagonal is added to S twice and cancels out, as in P1 + P1^T.
        let mut a = p2.to_vec();
        let mut s = vec![0; a.len()];
        for ((i, k), e) in upper_triangle(v).zip(p1.chunks(mb)) {
            for j in 0..o {
                self.madd(&mut a[(i * o + j) * mb..][..mb], e, o_mat(k, j));
                self.madd(&mut s[(k * o + j) * mb..][..mb], e, o_mat(i, j));
            }
        }
        s.iter_mut().zip(&a).for_each(|(s, a)| *s ^= a);
        let sk = [seed, o_bytes, p1, &s].concat();

        // P3 = O^T * a, folded into an upper triangular matrix.
        let mut ota = vec![0; o * o * mb];
        for (row, o_col) in ota.chunks_mut(o * mb).zip(o_bytes.chunks(self.bytes(v))) {
            for (a_row, x) in a.chunks(o * mb).zip(self.elems(o_col)) {
                self.madd(row, a_row, x);
            }
        }
        for (r, c) in upper_triangle(o) {
            let (rc, cr) = (&ota[(r * o + c) * mb..][..mb], &ota[(c * o + r) * mb..][..mb]);
            pk.extend(rc.iter().zip(cr).map(|(x, y)| if r == c { *x } else { x ^ y }));
        }
        (PublicKey { params: self, bytes: pk }, SecretKey { params: self, bytes: sk })
    }
}

impl PublicKey {
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.public_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self { params, bytes: bytes.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn params(&self) -> &'static Params {
        self.params
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let p = self.params;
        if sig.len() != p.signature_len() {
            return Err(Error::InvalidLength);
        }
        let (v, n, mb) = (p.v(), p.n, p.bytes(p.m));
        let (w, salt) = sig.split_at(p.bytes(n));
        let w: Vec<u8> = p.elems(w).collect();

        let mut ww = vec![0; n * n];
        for (i, (row, &wi)) in ww.chunks_mut(n).zip(&w).enumerate() {
            p.madd(&mut row[i..], &w[i..], wi);
        }
        let mut sums = vec![0; (1 << p.bits) * mb];
        let mut entries = self.bytes.chunks(mb);
        let mut add = |i: usize, j: usize| {
            let sum = &mut sums[usize::from(ww[i * n + j]) * mb..][..mb];
            sum.iter_mut().zip(entries.next().unwrap()).for_each(|(s, e)| *s ^= e);
        };

        (0..v).for_each(|i| (i..v).for_each(|j| add(i, j)));
        (0..v).for_each(|i| (v..n).for_each(|j| add(i, j)));
        (v..n).for_each(|i| (i..n).for_each(|j| add(i, j)));
        let mut y = vec![0; mb];
        for (c, sum) in sums.chunks(mb).enumerate() {
            p.madd(&mut y, sum, c as u8);
        }
        let digest = Shake256::default().chain(msg).chain(salt).finalize_boxed(mb);
        if ct_codecs::verify(&y, &digest) { Ok(()) } else { Err(Error::InvalidSignature) }
    }
}

impl SecretKey {
    pub fn from_bytes(params: &'static Params, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != params.secret_key_len() {
            return Err(Error::InvalidLength);
        }
        Ok(Self { params, bytes: bytes.to_vec() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn params(&self) -> &'static Params {
        self.params
    }

    pub fn sign(&self, msg: &[u8], rng: &mut (impl CryptoRng + ?Sized)) -> Result<Vec<u8>, Error> {
        let p = self.params;
        let (v, o, mb) = (p.v(), p.m, p.bytes(p.m));
        let (seed, rest) = self.bytes.split_at(SEED_LEN);
        let (o_bytes, rest) = rest.split_at(p.bytes(v) * o);
        let (p1, s) = rest.split_at(mb * tri_len(v));
        let mut salt = [0; SALT_LEN];
        rng.fill_bytes(&mut salt);

        let h = Shake256::default().chain(msg).chain(salt);
        let y = h.clone().finalize_boxed(mb);
        let h = h.chain(seed);

        for ctr in 0..u8::MAX {
            let mut vinegar_bytes = h.clone().chain([ctr]).finalize_boxed(p.bytes(v));
            let vinegar = || p.elems(&vinegar_bytes);

            // With the vinegar values fixed, the system is linear: L * x = y - v^T * P1 * v, with L = v^T * S.
            let mut l = vec![0; o * mb];
            for (s_row, x) in s.chunks(o * mb).zip(vinegar()) {
                p.madd(&mut l, s_row, x);
            }
            let (mut vp1, mut rows) = (vec![0; v * mb], p1);
            for (i, x) in vinegar().enumerate() {
                p.madd(&mut vp1[i * mb..], rows.split_off(..(v - i) * mb).unwrap(), x);
            }
            let mut rhs = y.to_vec();
            for (e, x) in vp1.chunks(mb).zip(vinegar()) {
                p.madd(&mut rhs, e, x);
            }
            let w = o + 1;
            let mut rows = vec![0; o * w];
            for (j, col) in l.chunks(mb).chain([&rhs[..]]).enumerate() {
                rows.chunks_mut(w).zip(p.elems(col)).for_each(|(row, x)| row[j] = x);
            }

            // Branch-free Gauss-Jordan: a zero pivot is fixed by adding the rows below, each multiplied by 0 unless the pivot is zero.
            let mut solvable = 1;
            for i in 0..o {
                let (above, rest) = rows.split_at_mut(i * w);
                let (pivot_row, below) = rest.split_at_mut(w);
                let pivot_row = &mut pivot_row[i..];
                for row in below.chunks(w) {
                    let pivot_is_zero = ((pivot_row[0] as u16).wrapping_sub(1) >> 15) as u8;
                    p.madd(pivot_row, &row[i..], pivot_is_zero);
                }
                let (mut inv, mut sq) = (1, pivot_row[0]); // inv = pivot^2 * pivot^4 * ... = pivot^(q-2)
                for _ in 1..p.bits {
                    sq = p.mul(sq, sq);
                    inv = p.mul(inv, sq);
                }
                let row = pivot_row.to_vec();
                pivot_row.fill(0);
                p.madd(pivot_row, &row, inv);
                solvable &= pivot_row[0]; // the pivot is now 1, or 0 if it couldn't be fixed
                for row in above.chunks_mut(w).chain(below.chunks_mut(w)) {
                    let factor = row[i];
                    p.madd(&mut row[i..], pivot_row, factor);
                }
            }
            if black_box(solvable) == 0 {
                continue;
            }

            // The signature is w || salt, where w = (vinegar + O * x, x).
            let x: Vec<u8> = rows.chunks(w).map(|row| row[o]).collect();
            for (col, &xj) in o_bytes.chunks(p.bytes(v)).zip(&x) {
                p.madd(&mut vinegar_bytes, col, xj);
            }
            let x = if p.bits == 4 {
                x.as_chunks().0.iter().map(|&[lo, hi]| lo | (hi << 4)).collect()
            } else {
                x
            };
            return Ok([&vinegar_bytes[..], &x, &salt].concat());
        }
        Err(Error::SigningFailed)
    }
}
