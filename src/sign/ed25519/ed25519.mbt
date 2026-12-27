// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// An Ed25519 verification key: a point on Edwards25519 in its 32-byte
/// compressed form.
struct PublicKey {
  raw : Bytes
  point : Point
}

///|
/// An Ed25519 signing key: the 32-byte secret seed, not the expanded scalar.
///
/// RFC 8032 calls the seed the private key and derives everything else from it,
/// which is why a key file holds 32 bytes and not 64.
struct PrivateKey {
  seed : Bytes
  scalar : BigInt
  prefix : Bytes
}

///|
/// The length of a seed, a public key and half a signature.
pub let key_size : Int32 = 32

///|
/// The length of a signature: `R ∥ S`.
pub let sig_size : Int32 = 64

///|
/// Read a public key from its 32 compressed bytes. Bytes that decode to no point
/// of the curve are refused.
pub fn PublicKey::new(raw : BytesView) -> PublicKey raise @spec.Broken {
  guard raw.length() == key_size else {
    raise @spec.Size(want=key_size, got=raw.length())
  }
  { raw: raw.to_owned(), point: decode(raw), }
}

///|
/// The 32 bytes this key is written as.
pub fn PublicKey::bytes(self : PublicKey) -> Bytes {
  self.raw
}

///|
/// A fresh signing key from 32 bytes of `source`, as Go's
/// `ed25519.GenerateKey` makes one and RFC 8032 §5.1.5 describes.
pub fn[S : @moonseed.Source] PrivateKey::generate(
  source : S,
) -> PrivateKey raise @moonseed.Unavailable {
  expand(@moonseed.bytes(key_size, source))
}

///|
/// Read a signing key from its 32-byte seed.
pub fn PrivateKey::new(seed : BytesView) -> PrivateKey raise @spec.Broken {
  guard seed.length() == key_size else {
    raise @spec.Size(want=key_size, got=seed.length())
  }
  expand(seed)
}

///|
/// A signing key from a secret of any length.
///
/// [`PrivateKey::new`] takes the 32-byte seed the key format stores. The
/// expansion itself — SHA-512 over the secret, then clamping — is defined for
/// an input of any length; RFC 8032 fixes the seed at 32 octets so that keys
/// have one written form, not because the arithmetic needs it. MariaDB's
/// `client_ed25519` keys a connection with the password directly, which is the
/// protocol this entry point exists for.
///
/// Anything that holds a real seed wants `new`: it is the one that refuses a
/// secret of the wrong length, and a length check is worth having.
pub fn PrivateKey::of_secret(secret : BytesView) -> PrivateKey {
  expand(secret)
}

///|
/// RFC 8032 §5.1.5: the secret's digest splits in two — the low half is clamped
/// into the scalar, the high half is the prefix that makes signing
/// deterministic. Clamping clears the three low bits to kill the cofactor and
/// pins bit 254 so every scalar has the same length.
fn expand(secret : BytesView) -> PrivateKey {
  let h = @sha2.hash(secret, kind=Sha512)
  let clamped : Array[Byte] = []
  clamped.push((h[0].to_int() & 0xF8).to_byte())
  for i in 1..<31 {
    clamped.push(h[i])
  }
  clamped.push(((h[31].to_int() & 0x7F) | 0x40).to_byte())
  {
    seed: secret.to_owned(),
    scalar: le_int(Bytes::from_array(clamped)[:]),
    prefix: h[32:64].to_owned(),
  }
}

///|
/// The secret this key was built from — the 32-byte seed for a key from
/// [`PrivateKey::new`], and whatever was handed to [`PrivateKey::of_secret`]
/// otherwise.
pub fn PrivateKey::bytes(self : PrivateKey) -> Bytes {
  self.seed
}

///|
/// The verification key that matches this signing key: `A = [s]B`.
pub fn PrivateKey::public(self : PrivateKey) -> PublicKey {
  let point = mul(self.scalar, base)
  { raw: encode(point), point, }
}

///|
pub extend PrivateKey with @spec.Signer::{sign}

///|
/// Sign a message (RFC 8032 §5.1.6).
///
/// The same key and message always give the same signature: the nonce is
/// `SHA-512(prefix ∥ message)` rather than a random number, which is what makes
/// the scheme immune to the entropy failures that have leaked ECDSA keys.
pub impl @spec.Signer for PrivateKey with fn sign(
  self : PrivateKey,
  msg : BytesView,
) -> Bytes {
  let a = encode(mul(self.scalar, base))
  let r = mod_l(
    le_int(@sha2.hash(join([self.prefix[:], msg])[:], kind=Sha512)[:]),
  )
  let big_r = encode(mul(r, base))
  let k = mod_l(
    le_int(@sha2.hash(join([big_r[:], a[:], msg])[:], kind=Sha512)[:]),
  )
  join([big_r[:], le_bytes(mod_l(r + k * self.scalar), key_size)[:]])
}

///|
pub extend PublicKey with @spec.Verifier::{verify}

///|
/// Check a 64-byte signature (RFC 8032 §5.1.7): `[S]B = R + [k]A`.
///
/// `S` at or above the group order is rejected, which is what stops a valid
/// signature being rewritten into a second, different, also-valid one.
pub impl @spec.Verifier for PublicKey with fn verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
) -> Bool {
  if sig.length() != sig_size {
    return false
  }
  let s = le_int(sig[32:64])
  if s >= l {
    return false
  }
  let r_pt = decode(sig[0:32]) catch { _ => return false }
  let k = mod_l(
    le_int(@sha2.hash(join([sig[0:32], self.raw[:], msg])[:], kind=Sha512)[:]),
  )
  let lhs = mul(s, base)
  let rhs = add(r_pt, mul(k, self.point))
  lhs.x == rhs.x && lhs.y == rhs.y
}

// ------------------------------------------------------------------ the curve

///|
/// The curve coefficient `d = -121665/121666`.
