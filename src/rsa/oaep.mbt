// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub fn PublicKey::encrypt(
  self : PublicKey,
  plain : BytesView,
  seed~ : BytesView,
  digest~ : Digest = Sha1,
  mgf? : Digest,
  label~ : BytesView = b""[:],
) -> Bytes raise @spec.Broken {
  let mgf = match mgf {
    Some(m) => m
    None => digest
  }
  let l_hash = digest_of(digest, label)
  let hlen = l_hash.length()
  let k = self.size
  let most = k - 2 * hlen - 2
  guard most >= 0 && plain.length() <= most else {
    raise @spec.Size(want=if most < 0 { 0 } else { most }, got=plain.length())
  }
  guard seed.length() == hlen else {
    raise @spec.Size(want=hlen, got=seed.length())
  }
  // DB = lHash || PS || 0x01 || M, padded to k - hLen - 1 octets.
  let db : Array[Byte] = []
  for b in l_hash {
    db.push(b)
  }
  for _ in 0..<(most - plain.length()) {
    db.push(0)
  }
  db.push(1)
  for b in plain {
    db.push(b)
  }
  let masked_db = xor(db, mgf1(mgf, seed, k - hlen - 1))
  let masked_seed = xor(
    seed.to_owned().to_array(),
    mgf1(mgf, Bytes::from_array(masked_db)[:], hlen),
  )
  // EM = 0x00 || maskedSeed || maskedDB
  let em : Array[Byte] = [0]
  for b in masked_seed {
    em.push(b)
  }
  for b in masked_db {
    em.push(b)
  }
  pow_public_mod(BigInt::from_octets(Bytes::from_array(em)[:]), self.e, self.n).to_octets(
    length=k,
  )
}

///|
/// Decrypt an RSAES-OAEP block (RFC 8017 §7.1.2).
///
/// Every way the block can be wrong reports the same [`@spec.Tag`], and the
/// checks all run before any of them is acted on: which check failed is exactly
/// what Manger's 2001 attack reads off, so it is not told apart here.
///
/// `digest`, `mgf` and `label` mean what they do in [`PublicKey::encrypt`] and
/// must match what encrypted the block.
pub fn PrivateKey::decrypt(
  self : PrivateKey,
  cipher : BytesView,
  digest~ : Digest = Sha1,
  mgf? : Digest,
  label~ : BytesView = b""[:],
) -> Bytes raise @spec.Broken {
  let mgf = match mgf {
    Some(m) => m
    None => digest
  }
  let l_hash = digest_of(digest, label)
  let hlen = l_hash.length()
  let k = self.size
  guard cipher.length() == k && k >= 2 * hlen + 2 else {
    raise @spec.Size(want=k, got=cipher.length())
  }
  let c = BigInt::from_octets(cipher)
  guard c < self.n else { raise @spec.Tag }
  let em = blind_op(self, c).to_octets(length=k)
  let masked_seed = em[1:1 + hlen].to_owned().to_array()
  let masked_db = em[1 + hlen:k].to_owned().to_array()
  let seed = xor(masked_seed, mgf1(mgf, Bytes::from_array(masked_db)[:], hlen))
  let db = xor(masked_db, mgf1(mgf, Bytes::from_array(seed)[:], k - hlen - 1))
  // DB = lHash' || PS || 0x01 || M: the leading octet must be zero, the hash
  // must match, and the padding must end in a single 0x01.
  let mut bad = em[0] != (0 : Byte)
  if !@spec.eq(l_hash[:], Bytes::from_array(db[0:hlen].to_owned())[:]) {
    bad = true
  }
  let mut at = -1
  for i in hlen..<db.length() {
    if db[i] == (1 : Byte) && at < 0 {
      at = i
    } else if db[i] != (0 : Byte) && at < 0 {
      bad = true
    }
  }
  if at < 0 {
    bad = true
  }
  guard !bad else { raise @spec.Tag }
  Bytes::from_array(db[at + 1:].to_owned())
}

///|
/// Encrypt under RSAES-PKCS1-v1_5 (RFC 8017 §7.2.1), returning a block exactly as
/// wide as the modulus.
///
/// Legacy, and dangerous where a peer can see the answer: the padding carries no
/// integrity, so a responder that tells a bad block from a bad padding hands over
/// a Bleichenbacher oracle, and the scheme has no place in a new design. It is
/// here because TLS's RSA key exchange, older CMS messages and a great deal of
/// deployed data are built on it.
///
/// `pad` is the `PS` octets, and it has to be `k - 3 - plain.length()` of them,
/// none zero: draw it fresh from a CSPRNG for every message, as RFC 8017 §7.2.1
/// step 3 asks, and draw again if it comes back with a zero in it. A fixed `pad`
/// makes the ciphertext deterministic, which is the one thing this scheme must
/// not be.
pub fn PublicKey::encrypt_pkcs1(
  self : PublicKey,
  plain : BytesView,
  pad~ : BytesView,
) -> Bytes raise @spec.Broken {
  let k = self.size
  // Two octets of header, a zero separator, and eight octets of padding at the
  // least — the width below which the encoding is not defined.
  guard k >= plain.length() + 11 else {
    raise @spec.Size(want=k - 11, got=plain.length())
  }
  let room = k - plain.length() - 3
  guard pad.length() == room else {
    raise @spec.Size(want=room, got=pad.length())
  }
  let em : Array[Byte] = [0, 2]
  for b in pad {
    guard b != (0 : Byte) else { raise @spec.Weak }
    em.push(b)
  }
  em.push(0)
  for b in plain {
    em.push(b)
  }
  pow_public_mod(BigInt::from_octets(Bytes::from_array(em)[:]), self.e, self.n).to_octets(
    length=k,
  )
}

///|
/// Decrypt an RSAES-PKCS1-v1_5 block (RFC 8017 §7.2.2).
///
/// Every way the block can be wrong reports the same [`@spec.Tag`], and every
/// check runs before any of them is acted on — distinguishing "no separator"
/// from "padding too short" is what Bleichenbacher's 1998 attack reads off, and
/// what a great many implementations have been broken by since. A caller that
/// puts this behind a network interface has to go further and make the failure
/// indistinguishable from a valid one — a fresh random of the right length, the
/// same work either way — because the timing of the answer is as good an oracle
/// as the error is.
pub fn PrivateKey::decrypt_pkcs1(
  self : PrivateKey,
  cipher : BytesView,
) -> Bytes raise @spec.Broken {
  let k = self.size
  guard cipher.length() == k && k >= 11 else {
    raise @spec.Size(want=k, got=cipher.length())
  }
  let c = BigInt::from_octets(cipher)
  guard c < self.n else { raise @spec.Tag }
  let em = blind_op(self, c).to_octets(length=k)
  // EM = 00 || 02 || PS || 00 || M, scanned without secret-dependent branches
  // to resist Bleichenbacher / Marvin padding-oracle timing leaks.
  let h0 = @spec.ct_eq_u32(em[0].to_uint(), 0U)
  let h1 = @spec.ct_eq_u32(em[1].to_uint(), 2U)
  let mut seen = @spec.Choice::false_()
  let mut at_u = 0U
  for i in 2..<k {
    let is_zero = @spec.ct_eq_u32(em[i].to_uint(), 0U)
    let first = is_zero.bit_and(seen.bit_not())
    at_u = @spec.ct_select_u32(first, at_u, i.reinterpret_as_uint())
    seen = seen.bit_or(is_zero)
  }
  let valid_len = @spec.ct_lt_u32(9U, at_u)
  let ok = h0.bit_and(h1).bit_and(seen).bit_and(valid_len)
  guard ok.to_bool() else { raise @spec.Tag }
  let at = at_u.reinterpret_as_int()
  Bytes::from_array(em[at + 1:].to_array())
}

///|
/// The digest of one message, for the label hash both directions need.
fn digest_of(d : Digest, msg : BytesView) -> Bytes {
  let h = hasher(d)
  h.write(msg)
  h.finish()
}

///|
/// `a` masked with `b`, which must be at least as long.
fn xor(a : Array[Byte], b : Bytes) -> Array[Byte] {
  let out : Array[Byte] = []
  for i in 0..<a.length() {
    out.push((a[i].to_int() ^ b[i].to_int()).to_byte())
  }
  out
}

///|
/// RSAEP (RFC 8017 §5.1.1): the message, `k` octets, raised to the public exponent. The bare
/// operation, for a framing this package does not write itself, as TLS's RSA key exchange has.
pub fn PublicKey::rsaep(
  self : PublicKey,
  message : BytesView,
) -> Bytes raise @spec.Broken {
  guard message.length() == self.size else {
    raise @spec.Size(want=self.size, got=message.length())
  }
  let m = BigInt::from_octets(message)
  guard m < self.n else { raise @spec.Tag }
  pow_public_mod(m, self.e, self.n).to_octets(length=self.size)
}

///|
/// RSADP (RFC 8017 §5.1.2): the inverse of `PublicKey::rsaep`. What comes back is unchecked, and a
/// caller that branches on it has built a padding oracle.
pub fn PrivateKey::rsadp(
  self : PrivateKey,
  cipher : BytesView,
) -> Bytes raise @spec.Broken {
  guard cipher.length() == self.size else {
    raise @spec.Size(want=self.size, got=cipher.length())
  }
  let c = BigInt::from_octets(cipher)
  guard c < self.n else { raise @spec.Tag }
  blind_op(self, c).to_octets(length=self.size)
}
