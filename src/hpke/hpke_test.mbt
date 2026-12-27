// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn hex(s : String) -> Bytes {
  try! @base16.decode(s)
}

///|
test "HPKE Base / PSK / Auth / AuthPSK round-trip and export" {
  let suite = @hpke.Suite::x25519_aes128()
  let sk_r = hex(
    "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
  )
  let pk_r = @x25519.public(sk_r[:])
  let sk_s = hex(
    "6738c67f06d9d5f94a0e9a0a0c8d3f9c02b1a8e7f6d5c4b3a291807f6e5d4c3b",
  )
  let pk_s = @x25519.public(sk_s[:])
  let sk_e = hex(
    "52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736",
  )
  let info = b"mooncrypt-hpke-info"[:]
  let aad = b"aad-header"[:]
  let msg = b"Beauty is truth, truth beauty"[:]
  let psk = b"0123456789abcdef0123456789abcdef"[:]
  let psk_id = b"psk-id-1"[:]

  // Base
  let (enc, sctx) = @hpke.setup_base_s_with(suite, pk_r[:], info, sk_e[:])
  let ct = sctx.seal(aad, msg)
  let rctx = @hpke.setup_base_r(suite, enc[:], sk_r[:], info)
  assert_eq(rctx.open(aad, ct[:]), msg.to_owned())
  assert_eq(
    sctx.export_secret(b"ctx"[:], 32),
    rctx.export_secret(b"ctx"[:], 32),
  )

  // PSK
  let (enc2, s2) = @hpke.setup_psk_s_with(
    suite,
    pk_r[:],
    info,
    psk,
    psk_id,
    sk_e[:],
  )
  let ct2 = s2.seal(aad, msg)
  let r2 = @hpke.setup_psk_r(suite, enc2[:], sk_r[:], info, psk, psk_id)
  assert_eq(r2.open(aad, ct2[:]), msg.to_owned())

  // Auth
  let (enc3, s3) = @hpke.setup_auth_s_with(
    suite,
    pk_r[:],
    info,
    sk_s[:],
    sk_e[:],
  )
  let ct3 = s3.seal(aad, msg)
  let r3 = @hpke.setup_auth_r(suite, enc3[:], sk_r[:], info, pk_s[:])
  assert_eq(r3.open(aad, ct3[:]), msg.to_owned())

  // AuthPSK
  let (enc4, s4) = @hpke.setup_auth_psk_s_with(
    suite,
    pk_r[:],
    info,
    psk,
    psk_id,
    sk_s[:],
    sk_e[:],
  )
  let ct4 = s4.seal(aad, msg)
  let r4 = @hpke.setup_auth_psk_r(
    suite,
    enc4[:],
    sk_r[:],
    info,
    psk,
    psk_id,
    pk_s[:],
  )
  assert_eq(r4.open(aad, ct4[:]), msg.to_owned())
}
