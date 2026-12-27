// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub fn PublicKey::verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
  context~ : BytesView = b""[:],
  prehash? : PreHash,
) -> Bool {
  if context.length() > context_size || sig.length() != self.kind.signature() {
    return false
  }
  verify_at(self, msg, sig, context, prehash)
}

///|
/// A hash function usable as the pre-hash of [`PrivateKey::sign`], which is
/// the twelve FIPS 204 §5.4 allows.
///
/// The list is the identity of the algorithm as well as its name: the object
/// identifier that goes in front of the digest is `2.16.840.1.101.3.4.2.x`
/// with `x` the position of the variant here, so the two cannot drift apart.
#derive(Eq, Debug)
pub(all) enum PreHash {
  Sha2_224
  Sha2_256
  Sha2_384
  Sha2_512
  Sha2_512_224
  Sha2_512_256
  Sha3_224
  Sha3_256
  Sha3_384
  Sha3_512
  Shake128
  Shake256
}

///|
pub extend PreHash with Eq::{equal, not_equal}

///|
pub extend PreHash with Debug::{to_repr}

///|
/// The last arc of the object identifier.
fn PreHash::code(self : PreHash) -> Int32 {
  match self {
    Sha2_256 => 1
    Sha2_384 => 2
    Sha2_512 => 3
    Sha2_224 => 4
    Sha2_512_224 => 5
    Sha2_512_256 => 6
    Sha3_224 => 7
    Sha3_256 => 8
    Sha3_384 => 9
    Sha3_512 => 10
    Shake128 => 11
    Shake256 => 12
  }
}

///|
/// The DER encoding of the hash function's object identifier (FIPS 204 §5.4):
/// tag `06`, length, then the arcs of `2.16.840.1.101.3.4.2.x`.
fn PreHash::oid(self : PreHash) -> Bytes {
  Bytes::from_array([
    b'\x06',
    b'\x09',
    b'\x60',
    b'\x86',
    b'\x48',
    b'\x01',
    b'\x65',
    b'\x03',
    b'\x04',
    b'\x02',
    self.code().to_byte(),
  ])
}

///|
/// The digest the pre-hash produces.
fn PreHash::digest(self : PreHash, msg : BytesView) -> Bytes {
  match self {
    Sha2_224 => @sha2.hash(msg, kind=@sha2.Sha224)
    Sha2_256 => @sha2.hash(msg, kind=@sha2.Sha256)
    Sha2_384 => @sha2.hash(msg, kind=@sha2.Sha384)
    Sha2_512 => @sha2.hash(msg, kind=@sha2.Sha512)
    Sha2_512_224 => @sha2.hash(msg, kind=@sha2.Sha512_224)
    Sha2_512_256 => @sha2.hash(msg, kind=@sha2.Sha512_256)
    Sha3_224 => @sha3.hash(msg, kind=@sha3.Sha3_224)
    Sha3_256 => @sha3.hash(msg, kind=@sha3.Sha3_256)
    Sha3_384 => @sha3.hash(msg, kind=@sha3.Sha3_384)
    Sha3_512 => @sha3.hash(msg, kind=@sha3.Sha3_512)
    Shake128 => @sha3.shake128(msg, 32)
    Shake256 => @sha3.shake256(msg, 64)
  }
}

///|
/// The message representative `mu` (FIPS 204 Algorithm 2 and §5.2): the hash of
/// the public-key hash and the framed message.
///
/// The frame is a domain byte, the context length, the context and then the
/// message. The domain byte is 1 for a pre-hashed signature and 0 for a plain
/// one, which is what stops the two from ever covering the same bytes; the
/// length keeps two different splits of the same bytes from colliding.
fn message_representative(
  tr : BytesView,
  context : BytesView,
  msg : BytesView,
  prehash : PreHash?,
) -> Bytes {
  let (domain, body) = match prehash {
    None => (b'\x00', msg)
    Some(p) => (b'\x01', concat([p.oid(), p.digest(msg)]))
  }
  guard context.length() <= context_size else {
    abort(
      "mldsa: a context string is at most \{context_size} bytes, not \{context.length()}",
    )
  }
  @sha3.shake256(
    concat([
      tr,
      Bytes::from_array([domain, context.length().to_byte()]),
      context,
      body,
    ]),
    64,
  )
}

///|
/// Sign a 64-byte external message representative `mu` (FIPS 204 §6.2).
pub fn PrivateKey::sign_mu(
  self : PrivateKey,
  mu : BytesView,
) -> Bytes raise @spec.Broken {
  guard mu.length() == 64 else {
    raise @spec.Broken::Size(want=64, got=mu.length())
  }
  sign_mu(self, mu.to_owned())
}

///|
/// Verify a signature against a 64-byte external message representative `mu`
/// (FIPS 204 §6.2).
pub fn PublicKey::verify_mu(
  self : PublicKey,
  mu : BytesView,
  sig : BytesView,
) -> Bool {
  if mu.length() != 64 || sig.length() != self.kind.signature() {
    return false
  }
  verify_mu(self, mu.to_owned(), sig) catch {
    _ => false
  }
}

///|
/// Sign without the context-length check, which the callers have made.
fn sign_at(
  key : PrivateKey,
  msg : BytesView,
  context : BytesView,
  prehash : PreHash?,
) -> Bytes {
  sign_mu(key, message_representative(key.tr, context, msg, prehash))
}

///|
/// Verify without the length checks, which the callers have made.
fn verify_at(
  key : PublicKey,
  msg : BytesView,
  sig : BytesView,
  context : BytesView,
  prehash : PreHash?,
) -> Bool {
  verify_inner(key, msg, sig, context, prehash) catch {
    _ => false
  }
}

///|
pub impl @spec.Signer for PrivateKey with fn sign(
  self : PrivateKey,
  msg : BytesView,
) -> Bytes {
  sign_at(self, msg, b""[:], None)
}

///|
pub impl @spec.Verifier for PublicKey with fn verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
) -> Bool {
  verify_at(self, msg, sig, b""[:], None)
}
