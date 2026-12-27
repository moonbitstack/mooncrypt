// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Hybrid KEM combining NIST P-256 ECDH with FIPS 203 ML-KEM-768.

///|
let p256_label : Bytes = b"P256-MLKEM768"

///|
pub let p256_public_size : Int32 = 1249

///|
pub let p256_ciphertext_size : Int32 = 1153

///|
pub let p256_shared_size : Int32 = 32

///|
/// Marker implementing `@spec.Kem` for `P256MlKem768`.
pub(all) struct P256MlKem768 {}

///|
pub impl @spec.Kem for P256MlKem768 with fn shared(_self : P256MlKem768) -> Int32 {
  p256_shared_size
}

///|
pub impl @spec.Kem for P256MlKem768 with fn encapsulation(_self : P256MlKem768) -> Int32 {
  p256_public_size
}

///|
pub impl @spec.Kem for P256MlKem768 with fn ciphertext(_self : P256MlKem768) -> Int32 {
  p256_ciphertext_size
}

///|
struct P256HybridPublic {
  pq_pk : @mlkem.PublicKey
  ec_pk : Bytes
  raw : Bytes
}

///|
struct P256HybridPrivate {
  pq_sk : @mlkem.PrivateKey
  ec_sk : Bytes
  ec_pk : Bytes
  pub_raw : Bytes
}

///|
fn p256_combiner(
  ss_pq : BytesView,
  ss_ec : BytesView,
  ct_ec : BytesView,
  pk_ec : BytesView,
) -> Bytes {
  @sha3.hash(
    concat_bytes([ss_pq, ss_ec, ct_ec, pk_ec, p256_label[:]])[:],
    kind=@sha3.Sha3_256,
  )
}

///|
/// Parse a `P256MlKem768` encapsulation key (`ML-KEM-768 ek (1184) || P-256 SEC1 uncompressed (65)`).
pub fn P256HybridPublic::new(
  raw : BytesView,
) -> P256HybridPublic raise @spec.Broken {
  guard raw.length() == p256_public_size else {
    raise @spec.Broken::Size(want=p256_public_size, got=raw.length())
  }
  let pq_pk = @mlkem.PublicKey::new(kind=@mlkem.K768, raw[0:1184])
  let ec_pk = raw[1184:1249].to_owned()
  { pq_pk, ec_pk, raw: raw.to_owned(), }
}

///|
pub fn P256HybridPublic::bytes(self : P256HybridPublic) -> Bytes {
  self.raw
}

///|
/// Generate a fresh `P256MlKem768` keypair from `source`.
pub fn[S : @moonseed.Source] P256HybridPrivate::generate(
  source : S,
) -> P256HybridPrivate raise @moonseed.Unavailable {
  let pq_sk = @mlkem.PrivateKey::generate(source, kind=@mlkem.K768)
  let ec_sk = @ecdh.generate(source, curve=@curve.P256)
  let ec_pk = @ecdh.public(ec_sk[:], curve=@curve.P256) catch {
    _ => abort("p256mlkem: invalid generated scalar")
  }
  let pub_raw = concat_bytes([pq_sk.encapsulation_key().bytes()[:], ec_pk[:]])
  { pq_sk, ec_sk, ec_pk, pub_raw, }
}

///|
pub fn P256HybridPrivate::public_key(
  self : P256HybridPrivate,
) -> P256HybridPublic {
  P256HybridPublic::new(self.pub_raw[:]) catch {
    _ => abort("p256mlkem: invalid own public key")
  }
}

///|
/// Encapsulate to `self` using `source`. Returns `(ciphertext, shared_secret)`.
pub fn[S : @moonseed.Source] P256HybridPublic::encapsulate(
  self : P256HybridPublic,
  source : S,
) -> (Bytes, Bytes) raise @spec.Broken {
  let es = @ecdh.generate(source, curve=@curve.P256) catch {
    _ => raise @spec.Broken::Weak
  }
  let ct_ec = @ecdh.public(es[:], curve=@curve.P256)
  let ss_ec = @ecdh.shared(es[:], self.ec_pk[:], curve=@curve.P256)
  let encap = self.pq_pk.encapsulate(source) catch {
    _ => raise @spec.Broken::Weak
  }
  let ct = concat_bytes([encap.ciphertext[:], ct_ec[:]])
  let ss = p256_combiner(encap.secret[:], ss_ec[:], ct_ec[:], self.ec_pk[:])
  (ct, ss)
}

///|
/// Decapsulate a `P256MlKem768` ciphertext (`ML-KEM-768 ct (1088) || P-256 SEC1 (65)`).
pub fn P256HybridPrivate::decapsulate(
  self : P256HybridPrivate,
  ct : BytesView,
) -> Bytes raise @spec.Broken {
  guard ct.length() == p256_ciphertext_size else {
    raise @spec.Broken::Size(want=p256_ciphertext_size, got=ct.length())
  }
  let ct_pq = ct[0:1088]
  let ct_ec = ct[1088:1153]
  let ss_pq = self.pq_sk.decapsulate(ct_pq)
  let ss_ec = @ecdh.shared(self.ec_sk[:], ct_ec, curve=@curve.P256)
  p256_combiner(ss_pq[:], ss_ec[:], ct_ec, self.ec_pk[:])
}
