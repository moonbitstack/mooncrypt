// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLS12-381 signatures (minimal-pubkey-size: PK in G1, signature in G2)
// supporting single-message verification and signature aggregation.

///|
/// Default IETF BLS ciphersuite DST (`BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_`).
pub let default_dst : Bytes = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_NUL_"

///|
/// A BLS12-381 secret scalar in `1..r-1`.
pub struct PrivateKey {
  sk : BigInt
}

///|
/// A BLS12-381 public key (`G1` point).
pub struct PublicKey {
  point : G1Point
}

///|
/// A BLS12-381 signature (`G2` point).
pub struct Signature {
  point : G2Point
}

///|
/// Construct a private key from a 32-byte big-endian scalar.
pub fn PrivateKey::new(bytes : BytesView) -> PrivateKey raise @spec.Broken {
  guard bytes.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=bytes.length())
  }
  let sk = BigInt::from_octets(bytes) % r
  guard sk > 0N else { raise @spec.Broken::Weak }
  { sk, }
}

///|
pub fn PrivateKey::public_key(self : PrivateKey) -> PublicKey {
  { point: G1Point::generator().mul(self.sk), }
}

///|
pub fn PublicKey::bytes(self : PublicKey) -> Bytes {
  self.point.encode()
}

///|
pub fn Signature::bytes(self : Signature) -> Bytes {
  self.point.encode()
}

///|
/// Sign `msg` under domain-separation tag `dst`.
pub fn PrivateKey::sign(
  self : PrivateKey,
  msg : BytesView,
  dst~ : BytesView = default_dst[:],
) -> Signature {
  let h = hash_to_g2(msg, dst)
  { point: h.mul(self.sk), }
}

///|
/// Verify `sig` on `msg` under `self` by checking `e(pk, H(msg)) == e(G1, sig)`.
pub fn PublicKey::verify(
  self : PublicKey,
  msg : BytesView,
  sig : Signature,
  dst~ : BytesView = default_dst[:],
) -> Bool {
  if self.point.infinity || sig.point.infinity {
    return false
  }
  let h = hash_to_g2(msg, dst)
  let lhs = pairing(self.point, h)
  let rhs = pairing(G1Point::generator(), sig.point)
  lhs.equal(rhs)
}

///|
/// Aggregate multiple BLS signatures into a single `G2` point.
pub fn aggregate(sigs : ArrayView[Signature]) -> Signature raise @spec.Broken {
  guard sigs.length() > 0 else { raise @spec.Broken::Weak }
  let mut acc = G2Point::identity()
  for s in sigs {
    acc = acc.add(s.point)
  }
  { point: acc, }
}

///|
/// Verify an aggregated signature over distinct messages:
/// checks `∏ e(pk_i, H(msg_i)) == e(G1, sig)`.
pub fn verify_aggregate(
  pks : ArrayView[PublicKey],
  msgs : ArrayView[BytesView],
  sig : Signature,
  dst~ : BytesView = default_dst[:],
) -> Bool {
  if pks.length() == 0 || pks.length() != msgs.length() || sig.point.infinity {
    return false
  }
  let pairs : Array[(G1Point, G2Point)] = []
  for i in 0..<pks.length() {
    if pks[i].point.infinity {
      return false
    }
    pairs.push((pks[i].point, hash_to_g2(msgs[i], dst)))
  }
  let lhs = final_exponentiation(multi_miller_loop(pairs[:]))
  let rhs = pairing(G1Point::generator(), sig.point)
  lhs.equal(rhs)
}
