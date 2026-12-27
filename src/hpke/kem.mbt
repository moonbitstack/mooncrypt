// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9180 HPKE DHKEM (`X25519` and `P-256`) and labeled HKDF helpers.

///|
#derive(Eq, Debug)
pub(all) enum KemId {
  DhkemP256HkdfSha256
  DhkemX25519HkdfSha256
}

///|
pub fn KemId::code(self : KemId) -> Int32 {
  match self {
    DhkemP256HkdfSha256 => 0x0010
    DhkemX25519HkdfSha256 => 0x0020
  }
}

///|
pub fn KemId::n_secret(self : KemId) -> Int32 {
  ignore(self)
  32
}

///|
pub fn KemId::n_enc(self : KemId) -> Int32 {
  match self {
    DhkemP256HkdfSha256 => 65
    DhkemX25519HkdfSha256 => 32
  }
}

///|
#derive(Eq, Debug)
pub(all) enum KdfId {
  HkdfSha256
  HkdfSha384
  HkdfSha512
}

///|
pub fn KdfId::code(self : KdfId) -> Int32 {
  match self {
    HkdfSha256 => 0x0001
    HkdfSha384 => 0x0002
    HkdfSha512 => 0x0003
  }
}

///|
pub fn KdfId::n_h(self : KdfId) -> Int32 {
  match self {
    HkdfSha256 => 32
    HkdfSha384 => 48
    HkdfSha512 => 64
  }
}

///|
fn KdfId::hash_fn(self : KdfId) -> () -> &@spec.Hash {
  match self {
    HkdfSha256 => () => @sha2.Hasher::new(kind=@sha2.Sha256)
    HkdfSha384 => () => @sha2.Hasher::new(kind=@sha2.Sha384)
    HkdfSha512 => () => @sha2.Hasher::new(kind=@sha2.Sha512)
  }
}

///|
#derive(Eq, Debug)
pub(all) enum AeadId {
  Aes128Gcm
  Aes256Gcm
  ChaCha20Poly1305
  ExportOnly
}

///|
pub fn AeadId::code(self : AeadId) -> Int32 {
  match self {
    Aes128Gcm => 0x0001
    Aes256Gcm => 0x0002
    ChaCha20Poly1305 => 0x0003
    ExportOnly => 0xFFFF
  }
}

///|
pub fn AeadId::n_k(self : AeadId) -> Int32 {
  match self {
    Aes128Gcm => 16
    Aes256Gcm => 32
    ChaCha20Poly1305 => 32
    ExportOnly => 0
  }
}

///|
pub fn AeadId::n_n(self : AeadId) -> Int32 {
  match self {
    ExportOnly => 0
    _ => 12
  }
}

///|
pub(all) struct Suite {
  kem : KemId
  kdf : KdfId
  aead : AeadId
}

///|
pub fn Suite::x25519_aes128() -> Suite {
  { kem: DhkemX25519HkdfSha256, kdf: HkdfSha256, aead: Aes128Gcm, }
}

///|
pub fn Suite::x25519_chacha() -> Suite {
  { kem: DhkemX25519HkdfSha256, kdf: HkdfSha256, aead: ChaCha20Poly1305, }
}

///|
fn i2osp2(v : Int32) -> Bytes {
  Bytes::from_array([((v >> 8) & 0xFF).to_byte(), (v & 0xFF).to_byte()])
}

///|
fn concat(parts : Array[BytesView]) -> Bytes {
  let buf = Buffer()
  for p in parts {
    buf.write_bytesview(p)
  }
  buf.to_bytes()
}

///|
fn kem_suite_id(kem : KemId) -> Bytes {
  concat([b"KEM"[:], i2osp2(kem.code())[:]])
}

///|
fn hpke_suite_id(suite : Suite) -> Bytes {
  concat([
    b"HPKE"[:],
    i2osp2(suite.kem.code())[:],
    i2osp2(suite.kdf.code())[:],
    i2osp2(suite.aead.code())[:],
  ])
}

///|
fn labeled_extract(
  kdf : KdfId,
  suite_id : BytesView,
  salt : BytesView,
  label : BytesView,
  ikm : BytesView,
) -> @hkdf.Prk {
  let labeled_ikm = concat([b"HPKE-v1"[:], suite_id, label, ikm])
  @hkdf.extract(labeled_ikm[:], kdf.hash_fn(), salt~)
}

///|
fn labeled_expand(
  _kdf : KdfId,
  suite_id : BytesView,
  prk : @hkdf.Prk,
  label : BytesView,
  info : BytesView,
  len : Int32,
) -> Bytes {
  let labeled_info = concat([
    i2osp2(len)[:],
    b"HPKE-v1"[:],
    suite_id,
    label,
    info,
  ])
  @hkdf.expand(prk, info=labeled_info[:], len~)
}

///|
fn extract_and_expand(
  kem : KemId,
  dh : BytesView,
  kem_context : BytesView,
) -> Bytes {
  let sid = kem_suite_id(kem)
  let eae_prk = labeled_extract(HkdfSha256, sid[:], b""[:], b"eae_prk"[:], dh)
  labeled_expand(
    HkdfSha256,
    sid[:],
    eae_prk,
    b"shared_secret"[:],
    kem_context,
    kem.n_secret(),
  )
}

///|
fn dh_public(kem : KemId, sk : BytesView) -> Bytes raise @spec.Broken {
  match kem {
    DhkemX25519HkdfSha256 => @x25519.public(sk)
    DhkemP256HkdfSha256 => @ecdh.public(sk, curve=@curve.P256)
  }
}

///|
fn dh_shared(
  kem : KemId,
  sk : BytesView,
  pk : BytesView,
) -> Bytes raise @spec.Broken {
  match kem {
    DhkemX25519HkdfSha256 => @x25519.shared(sk, pk)
    DhkemP256HkdfSha256 => @ecdh.shared(sk, pk, curve=@curve.P256)
  }
}

///|
fn kem_encap_with(
  kem : KemId,
  pk_r : BytesView,
  sk_e : BytesView,
  sk_s : BytesView?,
) -> (Bytes, Bytes) raise @spec.Broken {
  let enc = dh_public(kem, sk_e)
  let dh1 = dh_shared(kem, sk_e, pk_r)
  match sk_s {
    None => {
      let ctx = concat([enc[:], pk_r])
      (enc, extract_and_expand(kem, dh1[:], ctx[:]))
    }
    Some(s) => {
      let pk_s = dh_public(kem, s)
      let dh2 = dh_shared(kem, s, pk_r)
      let dh = concat([dh1[:], dh2[:]])
      let ctx = concat([enc[:], pk_r, pk_s[:]])
      (enc, extract_and_expand(kem, dh[:], ctx[:]))
    }
  }
}

///|
fn kem_decap(
  kem : KemId,
  enc : BytesView,
  sk_r : BytesView,
  pk_s : BytesView?,
) -> Bytes raise @spec.Broken {
  let pk_r = dh_public(kem, sk_r)
  let dh1 = dh_shared(kem, sk_r, enc)
  match pk_s {
    None => {
      let ctx = concat([enc, pk_r[:]])
      extract_and_expand(kem, dh1[:], ctx[:])
    }
    Some(ps) => {
      let dh2 = dh_shared(kem, sk_r, ps)
      let dh = concat([dh1[:], dh2[:]])
      let ctx = concat([enc, pk_r[:], ps])
      extract_and_expand(kem, dh[:], ctx[:])
    }
  }
}
