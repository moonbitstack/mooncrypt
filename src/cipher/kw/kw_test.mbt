// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "RFC 3394 official NIST AES-KW vectors (AES-128, AES-192, AES-256)" {
  // §4.1: Wrap 128 bits of Key Data with a 128-bit KEK
  let kek128 = @base16.decode("000102030405060708090A0B0C0D0E0F")
  let kd128 = @base16.decode("00112233445566778899AABBCCDDEEFF")
  let ct1 = @kw.wrap(kek128[:], kd128[:])
  assert_eq(
    @base16.encode(ct1[:], kind=Upper),
    "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5",
  )
  assert_eq(@kw.unwrap(kek128[:], ct1[:]), kd128)

  // §4.2: Wrap 128 bits of Key Data with a 192-bit KEK
  let kek192 = @base16.decode(
    "000102030405060708090A0B0C0D0E0F1011121314151617",
  )
  let ct2 = @kw.wrap(kek192[:], kd128[:])
  assert_eq(
    @base16.encode(ct2[:], kind=Upper),
    "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D",
  )
  assert_eq(@kw.unwrap(kek192[:], ct2[:]), kd128)

  // §4.3 & §4.6: AES-256 KEK with 128-bit and 256-bit Key Data
  let kek256 = @base16.decode(
    "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
  )
  let ct3 = @kw.wrap(kek256[:], kd128[:])
  assert_eq(
    @base16.encode(ct3[:], kind=Upper),
    "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7",
  )
  assert_eq(@kw.unwrap(kek256[:], ct3[:]), kd128)

  let kd256 = @base16.decode(
    "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F",
  )
  let ct6 = @kw.wrap(kek256[:], kd256[:])
  assert_eq(
    @base16.encode(ct6[:], kind=Upper),
    "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21",
  )
  assert_eq(@kw.unwrap(kek256[:], ct6[:]), kd256)

  // Tampered ciphertext must fail integrity check
  let bad = ct1.to_array()
  bad[0] = (bad[0].to_int() ^ 1).to_byte()
  let bad_res = try {
    ignore(@kw.unwrap(kek128[:], Bytes::from_array(bad)[:]))
    false
  } catch {
    @spec.Tag => true
    _ => false
  }
  assert_true(bad_res)
}

///|
test "RFC 5649 official NIST AES-KWP vectors (20-byte and 7-byte single-block)" {
  let kek = @base16.decode("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")

  // Example 1: 20 octets
  let p20 = @base16.decode("c37b7e6492584340bed12207808941155068f738")
  let c20 = @kw.wrap_pad(kek[:], p20[:])
  assert_eq(
    @base16.encode(c20[:]),
    "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
  )
  assert_eq(@kw.unwrap_pad(kek[:], c20[:]), p20)

  // Example 2: 7 octets (n == 1 direct single-block AES path)
  let p7 = @base16.decode("466f7250617369")
  let c7 = @kw.wrap_pad(kek[:], p7[:])
  assert_eq(@base16.encode(c7[:]), "afbeb0f07dfbf5419200f2ccb50bb24f")
  assert_eq(@kw.unwrap_pad(kek[:], c7[:]), p7)

  // Tampered KWP ciphertext rejected
  let bad = c7.to_array()
  bad[15] = (bad[15].to_int() ^ 0x80).to_byte()
  let bad_res = try {
    ignore(@kw.unwrap_pad(kek[:], Bytes::from_array(bad)[:]))
    false
  } catch {
    @spec.Tag => true
    _ => false
  }
  assert_true(bad_res)
}
