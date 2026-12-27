// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9180 HPKE key schedule and encryption/export contexts.

///|
#derive(Eq, Debug)
pub(all) enum Mode {
  Base
  Psk
  Auth
  AuthPsk
}

///|
fn Mode::code(self : Mode) -> Byte {
  match self {
    Base => b'\x00'
    Psk => b'\x01'
    Auth => b'\x02'
    AuthPsk => b'\x03'
  }
}

///|
priv struct Context {
  suite : Suite
  key : Bytes
  base_nonce : Bytes
  exporter_secret : Bytes
  mut seq : UInt64
}

///|
fn key_schedule(
  suite : Suite,
  mode : Mode,
  shared_secret : BytesView,
  info : BytesView,
  psk : BytesView,
  psk_id : BytesView,
) -> Context {
  let sid = hpke_suite_id(suite)
  let psk_id_hash = labeled_extract(
    suite.kdf,
    sid[:],
    b""[:],
    b"psk_id_hash"[:],
    psk_id,
  )
  let info_hash = labeled_extract(
    suite.kdf,
    sid[:],
    b""[:],
    b"info_hash"[:],
    info,
  )
  let ks_ctx = concat([
    Bytes::from_array([mode.code()])[:],
    psk_id_hash.bytes()[:],
    info_hash.bytes()[:],
  ])
  let secret = labeled_extract(
    suite.kdf,
    sid[:],
    shared_secret,
    b"secret"[:],
    psk,
  )
  let key = if suite.aead == ExportOnly {
    b""
  } else {
    labeled_expand(
      suite.kdf,
      sid[:],
      secret,
      b"key"[:],
      ks_ctx[:],
      suite.aead.n_k(),
    )
  }
  let base_nonce = if suite.aead == ExportOnly {
    b""
  } else {
    labeled_expand(
      suite.kdf,
      sid[:],
      secret,
      b"base_nonce"[:],
      ks_ctx[:],
      suite.aead.n_n(),
    )
  }
  let exporter_secret = labeled_expand(
    suite.kdf,
    sid[:],
    secret,
    b"exp"[:],
    ks_ctx[:],
    suite.kdf.n_h(),
  )
  { suite, key, base_nonce, exporter_secret, seq: 0UL, }
}

///|
fn Context::compute_nonce(self : Context) -> Bytes {
  let n = self.suite.aead.n_n()
  let out : FixedArray[Byte] = FixedArray::make(n, b'\x00')
  for i in 0..<n {
    out[i] = self.base_nonce[i]
  }
  for i in 0..<8 {
    let idx = n - 1 - i
    if idx >= 0 {
      out[idx] = out[idx] ^ ((self.seq >> (i * 8)) & 0xFFUL).to_byte()
    }
  }
  Bytes::from_array(out[:])
}

///|
fn make_aead(suite : Suite, key : BytesView) -> &@spec.Aead raise @spec.Broken {
  match suite.aead {
    Aes128Gcm | Aes256Gcm => @gcm.Gcm::new(@aes.Cipher::new(key)) as &@spec.Aead
    ChaCha20Poly1305 => @chachapoly.ChaChaPoly::new(key) as &@spec.Aead
    ExportOnly => raise @spec.Broken::Weak
  }
}

///|
/// HPKE sender context supporting sequential `seal` and `export`.
struct SenderContext {
  ctx : Context
}

///|
pub fn SenderContext::seal(
  self : SenderContext,
  aad : BytesView,
  plain : BytesView,
) -> Bytes raise @spec.Broken {
  let aead = make_aead(self.ctx.suite, self.ctx.key[:])
  let nonce = self.ctx.compute_nonce()
  let ct = aead.seal(nonce=nonce[:], plain~, aad~)
  self.ctx.seq += 1UL
  ct
}

///|
pub fn SenderContext::export_secret(
  self : SenderContext,
  exporter_context : BytesView,
  len : Int32,
) -> Bytes {
  let sid = hpke_suite_id(self.ctx.suite)
  let prk = @hkdf.Prk::new(
    self.ctx.exporter_secret[:],
    self.ctx.suite.kdf.hash_fn(),
  )
  labeled_expand(self.ctx.kdf(), sid[:], prk, b"sec"[:], exporter_context, len)
}

///|
fn Context::kdf(self : Context) -> KdfId {
  self.suite.kdf
}

///|
/// HPKE receiver context supporting sequential `open` and `export`.
struct ReceiverContext {
  ctx : Context
}

///|
pub fn ReceiverContext::open(
  self : ReceiverContext,
  aad : BytesView,
  cipher : BytesView,
) -> Bytes raise @spec.Broken {
  let aead = make_aead(self.ctx.suite, self.ctx.key[:])
  let nonce = self.ctx.compute_nonce()
  let pt = aead.open(nonce=nonce[:], cipher~, aad~)
  self.ctx.seq += 1UL
  pt
}

///|
pub fn ReceiverContext::export_secret(
  self : ReceiverContext,
  exporter_context : BytesView,
  len : Int32,
) -> Bytes {
  let sid = hpke_suite_id(self.ctx.suite)
  let prk = @hkdf.Prk::new(
    self.ctx.exporter_secret[:],
    self.ctx.suite.kdf.hash_fn(),
  )
  labeled_expand(self.ctx.kdf(), sid[:], prk, b"sec"[:], exporter_context, len)
}
