// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// X-Wing hybrid post-quantum KEM (`X25519` + `ML-KEM-768`) per
// `draft-connolly-cfrg-xwing-kem`.

///|
/// X-Wing domain-separation label: `\.//^\` (6 bytes).
let xwing_label : Bytes = b"\\.//^\\"

///|
pub let xwing_public_size : Int32 = 1216

///|
pub let xwing_private_size : Int32 = 32

///|
pub let xwing_ciphertext_size : Int32 = 1120

///|
pub let xwing_shared_size : Int32 = 32

///|
/// Marker implementing `@spec.Kem` for X-Wing (`X25519` + `ML-KEM-768`).
pub(all) struct XWing {}

///|
pub impl @spec.Kem for XWing with fn shared(_self : XWing) -> Int32 {
  xwing_shared_size
}

///|
pub impl @spec.Kem for XWing with fn encapsulation(_self : XWing) -> Int32 {
  xwing_public_size
}

///|
pub impl @spec.Kem for XWing with fn ciphertext(_self : XWing) -> Int32 {
  xwing_ciphertext_size
}

///|
struct XWingPublic {
  pq_pk : @mlkem.PublicKey
  x_pk : Bytes
  raw : Bytes
}

///|
struct XWingPrivate {
  seed : Bytes
  pq_sk : @mlkem.PrivateKey
  x_sk : Bytes
  x_pk : Bytes
  pub_raw : Bytes
}

///|
fn concat_bytes(parts : Array[BytesView]) -> Bytes {
  let buf = Buffer()
  for p in parts {
    buf.write_bytesview(p)
  }
  buf.to_bytes()
}

///|
fn xwing_combiner(
  ss_pq : BytesView,
  ss_x : BytesView,
  ct_x : BytesView,
  pk_x : BytesView,
) -> Bytes {
  @sha3.hash(
    concat_bytes([ss_pq, ss_x, ct_x, pk_x, xwing_label[:]])[:],
    kind=@sha3.Sha3_256,
  )
}

///|
/// Parse an X-Wing encapsulation key (`ML-KEM-768 ek (1184) || X25519 pk (32)`).
pub fn XWingPublic::new(raw : BytesView) -> XWingPublic raise @spec.Broken {
  guard raw.length() == xwing_public_size else {
    raise @spec.Broken::Size(want=xwing_public_size, got=raw.length())
  }
  let pq_pk = @mlkem.PublicKey::new(kind=@mlkem.K768, raw[0:1184])
  let x_pk = raw[1184:1216].to_owned()
  { pq_pk, x_pk, raw: raw.to_owned(), }
}

///|
pub fn XWingPublic::bytes(self : XWingPublic) -> Bytes {
  self.raw
}

///|
/// Expand an X-Wing keypair from a 32-byte seed (draft-connolly-cfrg-xwing-kem §5.2).
pub fn XWingPrivate::from_seed(
  seed : BytesView,
) -> XWingPrivate raise @spec.Broken {
  guard seed.length() == xwing_private_size else {
    raise @spec.Broken::Size(want=xwing_private_size, got=seed.length())
  }
  let expanded = @sha3.shake256(seed, 96)
  let pq_sk = @mlkem.PrivateKey::from_seed(kind=@mlkem.K768, expanded[0:64])
  let x_sk = expanded[64:96].to_owned()
  let x_pk = @x25519.public(x_sk[:])
  let pub_raw = concat_bytes([pq_sk.encapsulation_key().bytes()[:], x_pk[:]])
  { seed: seed.to_owned(), pq_sk, x_sk, x_pk, pub_raw, }
}

///|
/// Generate a fresh X-Wing keypair from `source`.
pub fn[S : @moonseed.Source] XWingPrivate::generate(
  source : S,
) -> XWingPrivate raise @moonseed.Unavailable {
  let seed = @moonseed.bytes(xwing_private_size, source)
  XWingPrivate::from_seed(seed[:]) catch {
    _ => abort("xwing: seed expansion failed")
  }
}

///|
pub fn XWingPrivate::public_key(self : XWingPrivate) -> XWingPublic {
  XWingPublic::new(self.pub_raw[:]) catch {
    _ => abort("xwing: invalid own public key")
  }
}

///|
pub fn XWingPrivate::seed(self : XWingPrivate) -> Bytes {
  self.seed
}

///|
/// Encapsulate deterministically using `es_x` (32B X25519 secret) and `m_pq` (32B ML-KEM randomness).
pub fn XWingPublic::encapsulate_with(
  self : XWingPublic,
  es_x : BytesView,
  m_pq : BytesView,
) -> (Bytes, Bytes) raise @spec.Broken {
  guard es_x.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=es_x.length())
  }
  guard m_pq.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=m_pq.length())
  }
  let ct_x = @x25519.public(es_x)
  let ss_x = @x25519.shared(es_x, self.x_pk[:])
  let encap = self.pq_pk.encapsulate_with(m_pq)
  let ct = concat_bytes([encap.ciphertext[:], ct_x[:]])
  let ss = xwing_combiner(encap.secret[:], ss_x[:], ct_x[:], self.x_pk[:])
  (ct, ss)
}

///|
/// Encapsulate to `self` using `source`. Returns `(ciphertext, shared_secret)`.
pub fn[S : @moonseed.Source] XWingPublic::encapsulate(
  self : XWingPublic,
  source : S,
) -> (Bytes, Bytes) raise @spec.Broken {
  let r = @moonseed.bytes(64, source) catch { _ => raise @spec.Broken::Weak }
  self.encapsulate_with(r[0:32], r[32:64])
}

///|
/// Decapsulate an X-Wing ciphertext `(ML-KEM-768 ct (1088) || X25519 ct (32))`.
pub fn XWingPrivate::decapsulate(
  self : XWingPrivate,
  ct : BytesView,
) -> Bytes raise @spec.Broken {
  guard ct.length() == xwing_ciphertext_size else {
    raise @spec.Broken::Size(want=xwing_ciphertext_size, got=ct.length())
  }
  let ct_pq = ct[0:1088]
  let ct_x = ct[1088:1120]
  let ss_pq = self.pq_sk.decapsulate(ct_pq)
  let ss_x = @x25519.shared(self.x_sk[:], ct_x)
  xwing_combiner(ss_pq[:], ss_x[:], ct_x, self.x_pk[:])
}
