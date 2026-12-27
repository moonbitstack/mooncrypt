// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "Ascon128 round-trip and tamper rejection" {
  let key = Bytes::makei(16, i => i.to_byte())
  let nonce = Bytes::makei(16, i => (i + 1).to_byte())
  let aad = b"ascon-aad"[:]
  let plain = b"lightweight cryptography sp 800-232"[:]
  let aead = @ascon.Ascon128::new(key[:])
  let ct = aead.seal(nonce=nonce[:], plain~, aad~)
  assert_eq(ct.length(), plain.length() + 16)
  let got = aead.open(nonce=nonce[:], cipher=ct[:], aad~)
  assert_eq(got, plain.to_owned())
  // Tamper tag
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

///|
test "AsconHash256 and AsconXof128 streaming consistency" {
  let msg = b"hello ascon sponge"[:]
  let h1 = @ascon.hash256(msg)
  let h2 = @ascon.AsconHash256::new()
  (h2 as &@spec.Hash).write(msg[0:5])
  (h2 as &@spec.Hash).write(msg[5:])
  assert_eq((h2 as &@spec.Hash).finish(), h1)
  assert_eq(h1.length(), 32)
  let full = @ascon.xof128(msg, 64)
  let x = @ascon.AsconXof128::new()
  (x as &@spec.Xof).write(msg)
  let a = (x as &@spec.Xof).squeeze(20)
  let b = (x as &@spec.Xof).squeeze(44)
  assert_eq(a.to_array() + b.to_array(), full.to_array())
}
