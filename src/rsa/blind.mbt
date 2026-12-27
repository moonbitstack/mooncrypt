// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn blind_op(key : PrivateKey, value : BigInt) -> BigInt {
  // No platform entropy on this host (an empty draw) or a zero blinder, and the
  // operation falls back to the same fixed-width exponentiation on the value
  // itself rather than refuse to answer.
  let raw = @moonseed.bytes(key.size, @system.source) catch {
    _ => Bytes::make(0, b'\x00')
  }
  blind_with(key, value, raw[:])
}

///|
/// The blind with the random handed in rather than drawn.
///
/// Split out from the draw so a test can hold the random still and read what the
/// secret exponentiation is given: `value * r^e mod n`, a fresh number on every
/// call, and never `value` itself. What comes back is `value^d mod n` whatever
/// `r` was — the inverse divides out exactly what the power multiplied in — and
/// `r` is not secret in any lasting sense, only the value and the exponent are.
fn blind_with(key : PrivateKey, value : BigInt, raw : BytesView) -> BigInt {
  if raw.length() == 0 {
    return exp_d(key, value)
  }
  let r = BigInt::from_octets(raw) % key.n
  if r <= 0N {
    return exp_d(key, value)
  }
  let blinded = blinder_apply(key, value, r)
  let powered = exp_d(key, blinded)
  let r_inv = modinv(r, key.n)
  powered * r_inv % key.n
}

///|
/// The value the secret exponentiation is handed: `value * r^e mod n`, where `r`
/// is random under the modulus, so the running time of that exponentiation stops
/// following the value it is really raising.
fn blinder_apply(key : PrivateKey, value : BigInt, r : BigInt) -> BigInt {
  value * pow_public_mod(r, key.e, key.n) % key.n
}

///|
/// `value^d mod n`: through the two fixed-width halves when the key carries its
/// CRT factors, through the single fixed-width engine otherwise.
fn exp_d(key : PrivateKey, value : BigInt) -> BigInt {
  match key.crt {
    Some(crt) => crt.dp(value)
    None => pow_mod(value, key.d, key.n)
  }
}

///|
pub extend PublicKey with @spec.Verifier::{verify}

///|
/// Check a signature.
///
/// For PKCS#1 the recovered block is compared with the one the message would
/// produce, rather than parsed — parsing is where the Bleichenbacher forgeries
/// of 2006 and 2016 got in, because a parser that ignores trailing bytes accepts
/// a forged signature under a small exponent.
pub impl @spec.Verifier for PublicKey with fn verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
) -> Bool {
  if sig.length() != self.size {
    return false
  }
  let s = BigInt::from_octets(sig)
  if s >= self.n {
    return false
  }
  let em = pow_public_mod(s, self.e, self.n).to_octets(length=self.size)
  match self.scheme {
    Pkcs1 => @spec.eq(em[:], pkcs1_encode(self.digest, msg, self.size)[:])
    Pss(salt~) | PssMgf(salt~, mgf=_) =>
      pss_check(
        Fixed(self.digest),
        Fixed(mask_of(self.scheme, self.digest)),
        msg,
        strip_em(em, em_len(self.n)),
        bit_len(self.n),
        salt,
      )
    PssShake(salt~, xof~) =>
      pss_check(
        Shake(xof),
        Shake(xof),
        msg,
        strip_em(em, em_len(self.n)),
        bit_len(self.n),
        salt,
      )
  }
}

///|
/// The `emLen`-octet encoding out of the `k`-octet block the exponentiation
/// returns.
///
/// The two are the same length unless the modulus is one bit longer than a whole
/// number of octets, and where they differ the encoding is the block's tail and
/// the octets in front of it must be zero. Anything else in front is not a
/// block this scheme can have produced, which is reported as an empty buffer —
/// shorter than any PSS block, so the check refuses it without a special case.
fn strip_em(em : Bytes, want : Int32) -> Bytes {
  let pad = em.length() - want
  if pad <= 0 {
    return em
  }
  for i in 0..<pad {
    guard em[i] == b'\x00' else { return b"" }
  }
  em[pad:].to_owned()
}

// ------------------------------------------------------------------- encoding

///|
/// How many bits the modulus occupies — the `modBits` of RFC 8017 §8.2.
fn bit_len(n : BigInt) -> Int32 {
  let mut bits = 0
  let mut rest = n
  while rest > (0 : BigInt) {
    bits += 1
    rest = rest >> 1
  }
  bits
}

///|
/// How many octets the modulus occupies — the width of every signature under it.
fn octets(n : BigInt) -> Int32 {
  (bit_len(n) + 7) / 8
}

///|
/// The length of an encoded message, `emLen = ⌈(modBits − 1)/8⌉` (§9.1.1
/// step 1).
///
/// It is the modulus's width except when the modulus is one bit longer than a
/// whole number of octets — a 2049-bit key, say — where the encoding is one
/// octet shorter and the signature carries the difference as a leading zero.
/// Using the modulus's width instead would put a byte of the mask where the
/// specification has none, every block would decode to a wrong `DB`, and the
/// fault would look like a bad signature rather than an off-by-one.
fn em_len(n : BigInt) -> Int32 {
  (bit_len(n) + 6) / 8
}

///|
fn hasher(d : Digest) -> &@spec.Hash {
  match d {
    Sha1 => return @sha1.Hasher::new()
    Sha224 => return @sha2.Hasher::new(kind=Sha224)
    Sha256 => return @sha2.Hasher::new()
    Sha384 => return @sha2.Hasher::new(kind=Sha384)
    Sha512 => return @sha2.Hasher::new(kind=Sha512)
    Sha512_224 => return @sha2.Hasher::new(kind=Sha512_224)
    Sha512_256 => return @sha2.Hasher::new(kind=Sha512_256)
    Sha3_224 => return @sha3.Hasher::new(kind=Sha3_224)
    Sha3_256 => return @sha3.Hasher::new(kind=Sha3_256)
    Sha3_384 => return @sha3.Hasher::new(kind=Sha3_384)
    Sha3_512 => return @sha3.Hasher::new(kind=Sha3_512)
  }
}

///|
/// The hash MGF1 runs under `scheme`: the message digest for [`Pss`], the one it
/// names for [`PssMgf`].
fn mask_of(scheme : Scheme, digest : Digest) -> Digest {
  match scheme {
    PssMgf(mgf~, salt=_) => mgf
    _ => digest
  }
}

///|
/// The hash a PSS block runs under.
///
/// `Fixed` is a digest of one length, masked through MGF1's counter. `Shake` is
/// a SHAKE at RFC 8702's length, masked natively: the profile is explicit that
/// the mask is one SHAKE call over the seed at the mask's length, not MGF1's
/// repeated hash of `seed ∥ counter`, and the two give different masks for every
/// input. The distinction reaches no further than this file — a caller names a
/// [`Digest`] or an [`Xof`], never one of these.
priv enum PssHash {
  Fixed(Digest)
  Shake(Xof)
}

///|
/// The `hLen` of a block under `h`.
fn pss_hash_size(h : PssHash) -> Int32 {
  match h {
    Fixed(d) => hasher(d).size()
    Shake(x) => x.size()
  }
}

///|
/// `len` octets out of SHAKE `x` over `seed`.
fn shake_bytes(x : Xof, seed : BytesView, len : Int32) -> Bytes {
  match x {
    Shake128 => @sha3.shake128(seed, len)
    Shake256 => @sha3.shake256(seed, len)
  }
}

///|
/// `h` over `msg`, at `h`'s own length.
fn pss_hash(h : PssHash, msg : BytesView) -> Bytes {
  match h {
    Fixed(d) => @spec.digest(hasher(d), msg)
    Shake(x) => shake_bytes(x, msg, x.size())
  }
}

///|
/// The mask over `seed`, `len` octets long.
fn pss_mask(h : PssHash, seed : BytesView, len : Int32) -> Bytes {
  match h {
    Fixed(d) => mgf1(d, seed, len)
    Shake(x) => shake_bytes(x, seed, len)
  }
}

///|
/// The seed [`pss_encode`] derives its salt from: this implementation's own
/// choice, since the salt is free, and the only part of a PSS block that no
/// specification constrains.
///
/// A fixed digest is keyed over the message hash, which is HMAC and the shape
/// RFC 6979 gives a deterministic nonce. A SHAKE is not keyed — it has no
/// block structure for HMAC to key — so the secret goes in front of the message
/// hash and the two are hashed together, which separates two messages and two
/// keys equally well for a value that is masked away immediately afterwards.
fn pss_seed(h : PssHash, secret : BytesView, m_hash : BytesView) -> Bytes {
  match h {
    Fixed(d) => @hmac.mac(secret, m_hash, fn() { hasher(d) })
    Shake(_) => {
      let joined : Array[Byte] = []
      for b in secret {
        joined.push(b)
      }
      for b in m_hash {
        joined.push(b)
      }
      pss_hash(h, Bytes::from_array(joined)[:])
    }
  }
}

///|
/// The salt length a signature uses: the digest's own under [`Auto`], the given
/// number under [`Exact`].
fn pss_salt_len(salt : Salt, hlen : Int32) -> Int32 {
  match salt {
    Auto => hlen
    Exact(n) => n
  }
}

///|
/// The DER `DigestInfo` header for each digest (RFC 8017 §9.2, note 1): an
/// `AlgorithmIdentifier` with a NULL parameter, then the `OCTET STRING` header.
///
/// The identifiers below SHA-1, SHA-2's and SHA-3's are all in NIST's arc
/// (`2.16.840.1.101.3.4.2`), which is why only the last arc differs between the
/// two families. They carry an explicit NULL parameter, which is what OpenSSL
/// writes and what the signatures in the vectors carry; RFC 8692, the SHA-3
/// counterpart of the profile this file's PSS follows, asks for the same.
