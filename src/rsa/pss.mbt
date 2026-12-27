// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn prefix(d : Digest) -> Bytes {
  match d {
    Sha1 => b"\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14"
    Sha224 =>
      b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x04\x05\x00\x04\x1c"
    Sha256 =>
      b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20"
    Sha384 =>
      b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x02\x05\x00\x04\x30"
    Sha512 =>
      b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40"
    Sha512_224 =>
      b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x05\x05\x00\x04\x1c"
    Sha512_256 =>
      b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x06\x05\x00\x04\x20"
    Sha3_224 =>
      b"\x30\x2d\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x07\x05\x00\x04\x1c"
    Sha3_256 =>
      b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x08\x05\x00\x04\x20"
    Sha3_384 =>
      b"\x30\x41\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x09\x05\x00\x04\x30"
    Sha3_512 =>
      b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x0a\x05\x00\x04\x40"
  }
}

///|
/// EMSA-PKCS1-v1_5 (RFC 8017 §9.2): `00 01 FF…FF 00 ∥ DigestInfo(H(m))`.
fn pkcs1_encode(d : Digest, msg : BytesView, size : Int32) -> Bytes {
  let tail = prefix(d)
  let h = @spec.digest(hasher(d), msg)
  let fill = size - tail.length() - h.length() - 3
  guard fill >= 8 else {
    abort("rsa: a \{size}-byte modulus is too small for this digest")
  }
  let em : Array[Byte] = [b'\x00', b'\x01']
  for _ in 0..<fill {
    em.push(b'\xFF')
  }
  em.push(b'\x00')
  for b in tail {
    em.push(b)
  }
  for b in h {
    em.push(b)
  }
  Bytes::from_array(em)
}

///|
/// MGF1 (RFC 8017 §B.2.1): a digest run as a counter mode to any length.
fn mgf1(d : Digest, seed : BytesView, len : Int32) -> Bytes {
  let out : Array[Byte] = []
  let h = hasher(d)
  let mut counter = 0
  while out.length() < len {
    h.reset()
    h.write(seed)
    h.write(
      Bytes::from_array([
        (counter >> 24).to_byte(),
        (counter >> 16).to_byte(),
        (counter >> 8).to_byte(),
        counter.to_byte(),
      ])[:],
    )
    for b in h.finish() {
      out.push(b)
    }
    counter += 1
  }
  Bytes::from_array(out[0:len].to_owned())
}

///|
/// EMSA-PSS-ENCODE (RFC 8017 §9.1.1), under a fixed digest or under a SHAKE.
///
/// The salt is derived from the private exponent and the message rather than
/// drawn at random. Any salt gives a valid signature — a length of zero is
/// explicitly permitted — so deriving it keeps signing reproducible and removes
/// the entropy source, exactly as RFC 6979 does for ECDSA.
///
/// `mgf` is the hash the mask runs under, which §9.1.1 step 6 lets differ from
/// the one `d` takes the message with; the salt's derivation follows `d`, because
/// it is this implementation's own and only the block's shape is standardised.
/// Under RFC 8702 the two are the same SHAKE, and the mask is one call at the
/// mask's length rather than MGF1's counter over it.
///
/// `mod_bits` is the modulus's bit length, which fixes both the encoding's
/// length, `emLen = ⌈(modBits − 1)/8⌉`, and how many of the first octet's bits
/// sit above it — the `8·emLen − emBits` of step 11. They are one parameter
/// because they are one fact about the key, and taking them apart is how a
/// 2048-bit key and a 2049-bit one end up sharing a clearing rule that is right
/// for one of them.
fn pss_encode(
  d : PssHash,
  mgf : PssHash,
  msg : BytesView,
  mod_bits : Int32,
  salt_len : Int32,
  secret : BigInt,
) -> Bytes {
  let len = (mod_bits + 6) / 8
  let unused = 8 * len - (mod_bits - 1)
  let hlen = pss_hash_size(d)
  let m_hash = pss_hash(d, msg)
  guard len >= hlen + salt_len + 2 else {
    abort("rsa: a \{len}-byte encoding cannot carry a \{salt_len}-byte salt")
  }
  let salt = if salt_len == 0 {
    b""
  } else {
    pss_mask(mgf, pss_seed(d, secret.to_octets()[:], m_hash[:]), salt_len)
  }
  // M' = eight zero octets ∥ mHash ∥ salt
  let primed : Array[Byte] = []
  for _ in 0..<8 {
    primed.push(b'\x00')
  }
  for b in m_hash {
    primed.push(b)
  }
  for b in salt {
    primed.push(b)
  }
  let digest = pss_hash(d, Bytes::from_array(primed)[:])
  let db_len = len - hlen - 1
  let db : Array[Byte] = []
  for _ in 0..<(db_len - salt_len - 1) {
    db.push(b'\x00')
  }
  db.push(b'\x01')
  for b in salt {
    db.push(b)
  }
  let mask = pss_mask(mgf, digest[:], db_len)
  let em : Array[Byte] = []
  for i in 0..<db_len {
    em.push((db[i].to_int() ^ mask[i].to_int()).to_byte())
  }
  // The bits above the modulus width must be zero (§9.1.1 step 11): one bit for
  // a modulus that is a whole number of octets wide, none for one bit more.
  em[0] = (em[0].to_int() & (0xFF >> unused)).to_byte()
  for b in digest {
    em.push(b)
  }
  em.push(b'\xBC')
  Bytes::from_array(em)
}

///|
/// EMSA-PSS-VERIFY (RFC 8017 §9.1.2).
///
/// The salt is read back out of the block rather than assumed, so a signature
/// made with any salt length verifies under [`Salt::Auto`] — which is what
/// interoperating with a peer who chose his own requires. A key that names an
/// exact length holds the block to it, the way RFC 8017 §9.1.2 step 11 requires:
/// a block made with a different salt is a valid PSS block under another
/// setting, not under this key.
///
/// `em` is already `emLen` octets — separating the encoding's length from the
/// signature's is [`strip_em`]'s job, done before this is called — and
/// `mod_bits` is the modulus's bit length, which says how many leading bits the
/// encoding may not use.
fn pss_check(
  d : PssHash,
  mgf : PssHash,
  msg : BytesView,
  em : Bytes,
  mod_bits : Int32,
  salt : Salt,
) -> Bool {
  let hlen = pss_hash_size(d)
  let len = em.length()
  let unused = 8 * len - (mod_bits - 1)
  if unused < 0 || unused > 7 {
    return false
  }
  if len < hlen + 2 || em[len - 1] != b'\xBC' {
    return false
  }
  if (em[0].to_int() & ((0xFF << (8 - unused)) & 0xFF)) != 0 {
    return false
  }
  let db_len = len - hlen - 1
  let digest = em[db_len:len - 1]
  let mask = pss_mask(mgf, digest, db_len)
  let db : Array[Byte] = []
  for i in 0..<db_len {
    db.push((em[i].to_int() ^ mask[i].to_int()).to_byte())
  }
  db[0] = (db[0].to_int() & (0xFF >> unused)).to_byte()
  let mut at = 0
  while at < db_len && db[at] == b'\x00' {
    at += 1
  }
  if at >= db_len || db[at] != b'\x01' {
    return false
  }
  match salt {
    Auto => ()
    Exact(want) => if db_len - at - 1 != want { return false }
  }
  let salt = db[at + 1:]
  let m_hash = pss_hash(d, msg)
  let primed : Array[Byte] = []
  for _ in 0..<8 {
    primed.push(b'\x00')
  }
  for b in m_hash {
    primed.push(b)
  }
  for b in salt {
    primed.push(b)
  }
  @spec.eq(pss_hash(d, Bytes::from_array(primed)[:])[:], digest)
}

// ----------------------------------------------------------------- encryption

///|
/// Encrypt under RSAES-OAEP (RFC 8017 §7.1.1), returning a block exactly as
/// wide as the modulus.
///
/// `seed` is the `hLen` random octets OAEP masks with, and it is a required
/// parameter rather than something drawn here: this library holds no entropy
/// source, and the seed is what makes the same message encrypt differently
/// twice. Go's `rsa.EncryptOAEP` and Rust's `rsa` crate take the randomness the
/// same way. **Reusing a seed across messages destroys OAEP's security** — draw
/// it fresh from the platform's CSPRNG for every call.
///
/// `digest` is the hash OAEP runs, and `mgf` the one MGF1 masks with; leaving
/// `mgf` out uses `digest`, which is what Go and Node do, while Python and Java
/// let the two differ, which is why it is a parameter here.
///
/// `digest` defaults to SHA-1: it is RFC 8017's own default, and what OpenSSL,
/// Java's `OAEPParameterSpec.DEFAULT` and Node all take. OAEP does not rest on
/// the hash's collision resistance, so this is not the choice it would be for a
/// signature — but Go and Python require the caller to name it, and a new
/// design should pass `digest=Sha256`.
///
/// The key's own `digest` and `scheme` govern signatures and are not consulted
/// here; encryption and signing are separate schemes over the same key.
