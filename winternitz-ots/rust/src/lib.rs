//! # Winternitz One-Time Signatures (WOTS), an educational implementation
//!
//! This is the Rust twin of `../wots.py`. Read the tutorial in
//! `../README.md` first; the comments here point back to its sections.
//!
//! ```
//! use wots::{keygen, Params};
//!
//! let params = Params::new(16).unwrap();
//! let (sk, pk) = keygen(params);
//! let sig = sk.sign(b"hello");          // `sk` is consumed here!
//! assert!(pk.verify(b"hello", &sig));
//! assert!(!pk.verify(b"hellp", &sig));
//! ```
//!
//! **One-time use is enforced by the type system:** [`SecretKey::sign`] takes
//! `self` by value, so after signing once the key is moved and the compiler
//! refuses to let you sign again. `SecretKey` is deliberately not `Clone`.
//! This doctest checks that signing twice really does not compile:
//!
//! ```compile_fail
//! use wots::{keygen, Params};
//! let (sk, _pk) = keygen(Params::new(16).unwrap());
//! let a = sk.sign(b"first");
//! let b = sk.sign(b"second"); // error[E0382]: use of moved value: `sk`
//! ```
//!
//! WARNING: for learning only. Not constant-time, no WOTS+ tweaks (seeds,
//! addresses), no zeroization of secrets. Do not protect real data with it.

use sha2::{Digest, Sha256};

/// Hash output size in bytes (SHA-256).
pub const N: usize = 32;

/// One 32-byte value: a secret key element, a chain step, a public key element.
pub type Hash = [u8; N];

// --------------------------------------------------------------------------
// Building blocks (tutorial sections 2 and 4)
// --------------------------------------------------------------------------

/// Our one-way function: SHA-256.
pub fn h(data: &[u8]) -> Hash {
    Sha256::digest(data).into()
}

/// Walk `steps` rungs up a hash chain: H(H(...H(x)...)).
/// `chain(x, 0) == x`, and `chain(&chain(x, a), b) == chain(x, a + b)`.
pub fn chain(x: &Hash, steps: usize) -> Hash {
    let mut v = *x;
    for _ in 0..steps {
        v = h(&v);
    }
    v
}

/// Split `data` into `out_len` digits of `log_w` bits each (most significant
/// first). `log_w` must be 2, 4 or 8 so digits never straddle a byte.
pub fn base_w(data: &[u8], log_w: usize, out_len: usize) -> Vec<usize> {
    let mask = (1usize << log_w) - 1;
    let mut digits = Vec::with_capacity(out_len);
    let (mut bits, mut nbits, mut i) = (0usize, 0usize, 0usize);
    while digits.len() < out_len {
        if nbits < log_w {
            bits = (bits << 8) | data[i] as usize;
            i += 1;
            nbits += 8;
        }
        nbits -= log_w;
        digits.push((bits >> nbits) & mask);
    }
    digits
}

/// Fill a buffer with cryptographically secure random bytes from the OS.
fn random_hash() -> Hash {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS random number generator failed");
    b
}

// --------------------------------------------------------------------------
// Parameters (tutorial sections 6, 8 and 9)
// --------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Winternitz parameter: rungs per chain (4, 16 or 256).
    pub w: usize,
    /// Bits per digit: log2(w).
    pub log_w: usize,
    /// Digits of the message hash.
    pub len1: usize,
    /// Digits of the checksum.
    pub len2: usize,
    /// Total number of chains: len1 + len2.
    pub len: usize,
}

impl Params {
    pub fn new(w: usize) -> Result<Self, String> {
        let log_w = match w {
            4 => 2,
            16 => 4,
            256 => 8,
            _ => return Err(format!("w must be 4, 16 or 256 (got {w})")),
        };
        let len1 = (8 * N).div_ceil(log_w);
        // len2 = floor(log2(len1 * (w-1)) / log_w) + 1
        let max_checksum = len1 * (w - 1);
        let log2_max = usize::BITS as usize - 1 - max_checksum.leading_zeros() as usize;
        let len2 = log2_max / log_w + 1;
        Ok(Params {
            w,
            log_w,
            len1,
            len2,
            len: len1 + len2,
        })
    }

    /// Checksum = sum of (w-1 - d) over the message digits, as `len2` base-w
    /// digits. Raising any message digit LOWERS the checksum (section 6).
    pub fn checksum_digits(&self, msg_digits: &[usize]) -> Vec<usize> {
        let mut csum: usize = msg_digits.iter().map(|d| self.w - 1 - d).sum();
        let mut out = vec![0; self.len2];
        for slot in out.iter_mut().rev() {
            *slot = csum % self.w;
            csum /= self.w;
        }
        out
    }

    /// Message -> how many steps to walk on each chain.
    pub fn digits(&self, message: &[u8]) -> Vec<usize> {
        let mut d = base_w(&h(message), self.log_w, self.len1);
        let c = self.checksum_digits(&d);
        d.extend(c);
        d
    }

    pub fn signature_bytes(&self) -> usize {
        self.len * N
    }
}

// --------------------------------------------------------------------------
// Keys and signatures (tutorial section 8)
// --------------------------------------------------------------------------

/// The private key: `len` random 32-byte values, the bottom rung of each chain.
/// Not `Clone`, and `sign` consumes it, so you can't accidentally sign twice.
pub struct SecretKey {
    pub params: Params,
    keys: Vec<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub params: Params,
    pub keys: Vec<Hash>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub keys: Vec<Hash>,
}

/// Generate a fresh key pair. Costs `len * (w-1)` hashes.
pub fn keygen(params: Params) -> (SecretKey, PublicKey) {
    let sk: Vec<Hash> = (0..params.len).map(|_| random_hash()).collect();
    let pk = sk.iter().map(|s| chain(s, params.w - 1)).collect();
    (
        SecretKey { params, keys: sk },
        PublicKey { params, keys: pk },
    )
}

impl SecretKey {
    /// Sign: on chain i, reveal the value after d_i steps.
    /// Takes `self` by value, so the key cannot be used again.
    pub fn sign(self, message: &[u8]) -> Signature {
        sign_with(&self, message)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self.params, &self.keys)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let (params, keys) = decode(bytes)?;
        Ok(SecretKey { params, keys })
    }
}

fn sign_with(sk: &SecretKey, message: &[u8]) -> Signature {
    let d = sk.params.digits(message);
    Signature {
        keys: sk
            .keys
            .iter()
            .zip(&d)
            .map(|(s, &di)| chain(s, di))
            .collect(),
    }
}

impl PublicKey {
    /// Verify: walk the remaining (w-1 - d_i) steps; every chain must land
    /// on the public key.
    pub fn verify(&self, message: &[u8], sig: &Signature) -> bool {
        if sig.keys.len() != self.params.len {
            return false;
        }
        let d = self.params.digits(message);
        sig.keys
            .iter()
            .zip(&d)
            .zip(&self.keys)
            .all(|((s, &di), p)| chain(s, self.params.w - 1 - di) == *p)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encode(self.params, &self.keys)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        let (params, keys) = decode(bytes)?;
        Ok(PublicKey { params, keys })
    }
}

impl Signature {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.keys.concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if !bytes.len().is_multiple_of(N) {
            return Err("signature length is not a multiple of 32".into());
        }
        Ok(Signature {
            keys: bytes.chunks(N).map(|c| c.try_into().unwrap()).collect(),
        })
    }
}

// Key file format: 1 byte log2(w), then `len` 32-byte values.
fn encode(params: Params, keys: &[Hash]) -> Vec<u8> {
    let mut out = vec![params.log_w as u8];
    out.extend(keys.concat());
    out
}

fn decode(bytes: &[u8]) -> Result<(Params, Vec<Hash>), String> {
    let (&log_w, rest) = bytes.split_first().ok_or("empty key")?;
    let params = Params::new(1usize << log_w)?;
    if rest.len() != params.len * N {
        return Err(format!(
            "expected {} key bytes, got {}",
            params.len * N,
            rest.len()
        ));
    }
    Ok((
        params,
        rest.chunks(N).map(|c| c.try_into().unwrap()).collect(),
    ))
}

/// Things you must never do, exposed so `attacks` can demonstrate them.
pub mod insecure {
    use super::*;

    /// Sign WITHOUT consuming the key, i.e. allow key reuse. Only for the
    /// attack demo in tutorial section 10.
    pub fn sign_reusing_key(sk: &SecretKey, message: &[u8]) -> Signature {
        sign_with(sk, message)
    }

    /// Sign raw digits chosen by the caller (no hashing, no checksum added).
    /// Only for the missing-checksum demo in tutorial section 5.
    pub fn sign_digits(sk: &SecretKey, digits: &[usize]) -> Vec<Hash> {
        sk.keys
            .iter()
            .zip(digits)
            .map(|(s, &d)| chain(s, d))
            .collect()
    }
}

// --------------------------------------------------------------------------
// Tests
// --------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn params_match_rfc8391_for_w16() {
        let p = Params::new(16).unwrap();
        assert_eq!((p.len1, p.len2, p.len), (64, 3, 67));
    }

    #[test]
    fn params_other_w() {
        let p = Params::new(4).unwrap();
        assert_eq!((p.len1, p.len2, p.len), (128, 5, 133));
        let p = Params::new(256).unwrap();
        assert_eq!((p.len1, p.len2, p.len), (32, 2, 34));
        assert!(Params::new(8).is_err());
    }

    #[test]
    fn base_w_splits_correctly() {
        assert_eq!(base_w(&[0x12, 0x34], 4, 4), vec![1, 2, 3, 4]);
        assert_eq!(base_w(&[0b11_10_01_00], 2, 4), vec![3, 2, 1, 0]);
        assert_eq!(base_w(&[7, 200], 8, 2), vec![7, 200]);
    }

    #[test]
    fn chain_composes() {
        let x = [7u8; N];
        assert_eq!(chain(&chain(&x, 3), 4), chain(&x, 7));
        assert_eq!(chain(&x, 0), x);
    }

    #[test]
    fn sign_and_verify_all_w() {
        for w in [4, 16, 256] {
            let (sk, pk) = keygen(Params::new(w).unwrap());
            let sig = sk.sign(b"msg");
            assert!(pk.verify(b"msg", &sig));
            assert!(!pk.verify(b"msh", &sig));
        }
    }

    #[test]
    fn tampered_or_truncated_signature_rejected() {
        let (sk, pk) = keygen(Params::new(16).unwrap());
        let mut sig = sk.sign(b"msg");
        let mut short = sig.clone();
        short.keys.pop();
        assert!(!pk.verify(b"msg", &short));
        sig.keys[5] = [0u8; N];
        assert!(!pk.verify(b"msg", &sig));
    }

    #[test]
    fn checksum_goes_down_when_message_goes_up() {
        let p = Params::new(16).unwrap();
        let low = vec![0; p.len1];
        let mut high = low.clone();
        high[0] = 1;
        assert!(p.checksum_digits(&high) < p.checksum_digits(&low));
    }

    #[test]
    fn serialization_roundtrip() {
        let p = Params::new(16).unwrap();
        let (sk, pk) = keygen(p);
        let sk2 = SecretKey::from_bytes(&sk.to_bytes()).unwrap();
        let pk2 = PublicKey::from_bytes(&pk.to_bytes()).unwrap();
        assert_eq!(pk, pk2);
        let sig = Signature::from_bytes(&sk2.sign(b"m").to_bytes()).unwrap();
        assert!(pk2.verify(b"m", &sig));
        drop(sk);
    }
}
