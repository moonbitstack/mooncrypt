// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub let context_size : Int32 = 255

///|
/// A hash function usable as the pre-hash of [`PrivateKey::sign`].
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
/// The last arc of the object identifier, `2.16.840.1.101.3.4.2.x`.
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
/// The message as the signature covers it: a domain byte, the context and its
/// length, then the message — or its pre-hash behind an object identifier.
fn framed(context : BytesView, msg : BytesView, prehash : PreHash?) -> Bytes {
  guard context.length() <= context_size else {
    abort(
      "slhdsa: a context string is at most \{context_size} bytes, not \{context.length()}",
    )
  }
  let (domain, body) = match prehash {
    None => (b'\x00', msg)
    Some(p) => (b'\x01', concat([p.oid(), p.digest(msg)]))
  }
  concat([
    Bytes::from_array([domain, context.length().to_byte()]),
    context,
    body,
  ])
}

///|
pub fn PrivateKey::sign(
  self : PrivateKey,
  msg : BytesView,
  context~ : BytesView = b""[:],
  prehash? : PreHash,
) -> Bytes {
  sign_inner(self, framed(context, msg, prehash), None)
}

///|
pub fn[S : @moonseed.Source] PrivateKey::sign_randomized(
  self : PrivateKey,
  msg : BytesView,
  source : S,
  context~ : BytesView = b""[:],
  prehash? : PreHash,
) -> Bytes raise @moonseed.Unavailable {
  let opt_rand = @moonseed.bytes(self.kind.n(), source)
  sign_inner(self, framed(context, msg, prehash), Some(opt_rand))
}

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
  verify_inner(self, framed(context, msg, prehash), sig)
}

///|
pub impl @spec.Signer for PrivateKey with fn sign(
  self : PrivateKey,
  msg : BytesView,
) -> Bytes {
  sign_inner(self, framed(b""[:], msg, None), None)
}

///|
pub impl @spec.Verifier for PublicKey with fn verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
) -> Bool {
  verify_inner(self, framed(b""[:], msg, None), sig)
}
