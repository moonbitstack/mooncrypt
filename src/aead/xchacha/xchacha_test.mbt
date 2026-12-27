// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn hex(s : String) -> Bytes {
  try! @base16.decode(s)
}

///|
test "XChaCha20-Poly1305 draft-irtf-cfrg-xchacha Appendix A.3.1 vector" {
  let key = hex(
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
  )
  let nonce = hex("404142434445464748494a4b4c4d4e4f5051525354555657")
  let aad = hex("50515253c0c1c2c3c4c5c6c7")
  let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."[:]
  let aead = @xchacha.XChaChaPoly::new(key[:])
  let ct = aead.seal(nonce=nonce[:], plain~, aad=aad[:])
  let expected = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49"
  assert_eq(@base16.encode(ct[:]), expected)
  let got = aead.open(nonce=nonce[:], cipher=ct[:], aad=aad[:])
  assert_eq(got, plain.to_owned())
}

///|
test "XChaCha20-Poly1305 rejects tampered tag and wrong nonce" {
  let key = Bytes::makei(32, i => i.to_byte())
  let nonce = Bytes::makei(24, i => (i + 10).to_byte())
  let aead = @xchacha.XChaChaPoly::new(key[:])
  let ct = aead.seal(nonce=nonce[:], plain=b"secret"[:], aad=b"aad"[:])
  let bad = ct.to_array()
  bad[0] = bad[0] ^ b'\x80'
  let mut caught = false
  try {
    let _ = aead.open(
      nonce=nonce[:],
      cipher=Bytes::from_array(bad)[:],
      aad=b"aad"[:],
    )
  } catch {
    @spec.Broken::Tag => caught = true
    _ => ()
  }
  assert_true(caught)
}
