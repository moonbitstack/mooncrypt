// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn hex(s : String) -> Bytes {
  try! @base16.decode(s)
}

///|
test "RFC 8452 AES-128-GCM-SIV Appendix C.1 vectors" {
  let key = hex("01000000000000000000000000000000")
  let nonce = hex("030000000000000000000000")
  let aead = @gcmsiv.GcmSiv::new(key[:])
  // Empty plaintext, empty AAD
  let ct0 = aead.seal(nonce=nonce[:], plain=b""[:], aad=b""[:])
  assert_eq(@base16.encode(ct0[:]), "dc20e2d83f25705bb49e439eca56de25")
  assert_eq(aead.open(nonce=nonce[:], cipher=ct0[:], aad=b""[:]), b"")
  // 8-byte plaintext, empty AAD
  let pt8 = hex("0100000000000000")
  let ct8 = aead.seal(nonce=nonce[:], plain=pt8[:], aad=b""[:])
  assert_eq(
    @base16.encode(ct8[:]),
    "b5d839330ac7b786578782fff6013b815b287c22493a364c",
  )
  assert_eq(aead.open(nonce=nonce[:], cipher=ct8[:], aad=b""[:]), pt8)
}

///|
test "RFC 8452 AES-256-GCM-SIV round-trip and tamper rejection" {
  let key = hex(
    "0100000000000000000000000000000000000000000000000000000000000000",
  )
  let nonce = hex("030000000000000000000000")
  let aad = b"header"[:]
  let plain = b"hello aes-gcm-siv"[:]
  let aead = @gcmsiv.GcmSiv::new(key[:])
  let ct = aead.seal(nonce=nonce[:], plain~, aad~)
  let got = aead.open(nonce=nonce[:], cipher=ct[:], aad~)
  assert_eq(got, b"hello aes-gcm-siv")
  // Flip one bit in tag
  let bad = ct.to_array()
  bad[bad.length() - 1] = bad[bad.length() - 1] ^ b'\x01'
  let mut failed = false
  try {
    let _ = aead.open(nonce=nonce[:], cipher=Bytes::from_array(bad)[:], aad~)
  } catch {
    @spec.Broken::Tag => failed = true
    _ => ()
  }
  assert_true(failed)
}
