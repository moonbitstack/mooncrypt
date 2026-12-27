// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9180 HPKE public entry points for all four modes:
// `Base`, `Psk`, `Auth`, and `AuthPsk`.

///|
fn generate_ephemeral(kem : KemId) -> Bytes {
  let _ = kem
  b""
}

///|
/// Setup a Base-mode sender context with an explicit ephemeral private key.
pub fn setup_base_s_with(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  sk_e : BytesView,
) -> (Bytes, SenderContext) raise @spec.Broken {
  let (enc, ss) = kem_encap_with(suite.kem, pk_r, sk_e, None)
  let ctx = key_schedule(suite, Base, ss[:], info, b""[:], b""[:])
  (enc, { ctx, })
}

///|
/// Setup a Base-mode sender context using entropy from `source`.
pub fn[S : @moonseed.Source] setup_base_s(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  source : S,
) -> (Bytes, SenderContext) raise @spec.Broken {
  let _ = generate_ephemeral
  let sk_e = match suite.kem {
    DhkemX25519HkdfSha256 =>
      @moonseed.bytes(32, source) catch {
        _ => raise @spec.Broken::Weak
      }
    DhkemP256HkdfSha256 =>
      @ecdh.generate(source, curve=@curve.P256) catch {
        _ => raise @spec.Broken::Weak
      }
  }
  setup_base_s_with(suite, pk_r, info, sk_e[:])
}

///|
/// Setup a Base-mode receiver context.
pub fn setup_base_r(
  suite : Suite,
  enc : BytesView,
  sk_r : BytesView,
  info : BytesView,
) -> ReceiverContext raise @spec.Broken {
  let ss = kem_decap(suite.kem, enc, sk_r, None)
  { ctx: key_schedule(suite, Base, ss[:], info, b""[:], b""[:]), }
}

///|
/// Setup a PSK-mode sender context with explicit ephemeral key.
pub fn setup_psk_s_with(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  psk : BytesView,
  psk_id : BytesView,
  sk_e : BytesView,
) -> (Bytes, SenderContext) raise @spec.Broken {
  let (enc, ss) = kem_encap_with(suite.kem, pk_r, sk_e, None)
  let ctx = key_schedule(suite, Psk, ss[:], info, psk, psk_id)
  (enc, { ctx, })
}

///|
/// Setup a PSK-mode receiver context.
pub fn setup_psk_r(
  suite : Suite,
  enc : BytesView,
  sk_r : BytesView,
  info : BytesView,
  psk : BytesView,
  psk_id : BytesView,
) -> ReceiverContext raise @spec.Broken {
  let ss = kem_decap(suite.kem, enc, sk_r, None)
  { ctx: key_schedule(suite, Psk, ss[:], info, psk, psk_id), }
}

///|
/// Setup an Auth-mode sender context with explicit ephemeral key.
pub fn setup_auth_s_with(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  sk_s : BytesView,
  sk_e : BytesView,
) -> (Bytes, SenderContext) raise @spec.Broken {
  let (enc, ss) = kem_encap_with(suite.kem, pk_r, sk_e, Some(sk_s))
  let ctx = key_schedule(suite, Auth, ss[:], info, b""[:], b""[:])
  (enc, { ctx, })
}

///|
/// Setup an Auth-mode receiver context.
pub fn setup_auth_r(
  suite : Suite,
  enc : BytesView,
  sk_r : BytesView,
  info : BytesView,
  pk_s : BytesView,
) -> ReceiverContext raise @spec.Broken {
  let ss = kem_decap(suite.kem, enc, sk_r, Some(pk_s))
  { ctx: key_schedule(suite, Auth, ss[:], info, b""[:], b""[:]), }
}

///|
/// Setup an AuthPSK-mode sender context with explicit ephemeral key.
pub fn setup_auth_psk_s_with(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  psk : BytesView,
  psk_id : BytesView,
  sk_s : BytesView,
  sk_e : BytesView,
) -> (Bytes, SenderContext) raise @spec.Broken {
  let (enc, ss) = kem_encap_with(suite.kem, pk_r, sk_e, Some(sk_s))
  let ctx = key_schedule(suite, AuthPsk, ss[:], info, psk, psk_id)
  (enc, { ctx, })
}

///|
/// Setup an AuthPSK-mode receiver context.
pub fn setup_auth_psk_r(
  suite : Suite,
  enc : BytesView,
  sk_r : BytesView,
  info : BytesView,
  psk : BytesView,
  psk_id : BytesView,
  pk_s : BytesView,
) -> ReceiverContext raise @spec.Broken {
  let ss = kem_decap(suite.kem, enc, sk_r, Some(pk_s))
  { ctx: key_schedule(suite, AuthPsk, ss[:], info, psk, psk_id), }
}

///|
/// Single-shot Base-mode seal returning `(enc, ciphertext)`.
pub fn[S : @moonseed.Source] seal_base(
  suite : Suite,
  pk_r : BytesView,
  info : BytesView,
  aad : BytesView,
  plain : BytesView,
  source : S,
) -> (Bytes, Bytes) raise @spec.Broken {
  let (enc, ctx) = setup_base_s(suite, pk_r, info, source)
  (enc, ctx.seal(aad, plain))
}

///|
/// Single-shot Base-mode open.
pub fn open_base(
  suite : Suite,
  enc : BytesView,
  sk_r : BytesView,
  info : BytesView,
  aad : BytesView,
  cipher : BytesView,
) -> Bytes raise @spec.Broken {
  let ctx = setup_base_r(suite, enc, sk_r, info)
  ctx.open(aad, cipher)
}
