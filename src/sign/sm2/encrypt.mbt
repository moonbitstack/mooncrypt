// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// SM2 public-key encryption and decryption (GB/T 32918.4-2016) in C1||C3||C2
// layout, where C1 is the 65-byte uncompressed point `04 || x || y`, C3 is the
// 32-byte SM3 digest, and C2 is the XOR-masked plaintext.

///|
fn kdf_sm3(z : BytesView, klen : Int32) -> Bytes {
  let out : Array[Byte] = []
  let mut ct = 1U
  while out.length() < klen {
    let buf = Buffer(capacity=z.length() + 4)
    buf.write_bytesview(z)
    buf.write_byte(((ct >> 24) & 0xFFU).to_byte())
    buf.write_byte(((ct >> 16) & 0xFFU).to_byte())
    buf.write_byte(((ct >> 8) & 0xFFU).to_byte())
    buf.write_byte((ct & 0xFFU).to_byte())
    let d = @sm3.hash(buf.to_bytes()[:])
    for i in 0..<d.length() {
      if out.length() < klen {
        out.push(d[i])
      }
    }
    ct += 1U
  }
  Bytes::from_array(out)
}

///|
fn all_zero(b : BytesView) -> Bool {
  let mut acc = 0U
  for i in 0..<b.length() {
    acc = acc | b[i].to_uint()
  }
  acc == 0U
}

///|
fn concat_enc(parts : Array[BytesView]) -> Bytes {
  let buf = Buffer()
  for p in parts {
    buf.write_bytesview(p)
  }
  buf.to_bytes()
}

///|
/// Encrypt `plain` using a deterministic ephemeral scalar `k` (GB/T 32918.4).
/// Returns `C1 || C3 || C2` (65 + 32 + `plain.length()` bytes).
pub fn PublicKey::encrypt_with_k(
  self : PublicKey,
  plain : BytesView,
  k_bytes : BytesView,
) -> Bytes raise @spec.Broken {
  let k = BigInt::from_octets(k_bytes)
  guard k >= 1N && k < curve.n else { raise @spec.Broken::Weak }
  let (c1x, c1y, c1_inf) = affine(jmul(k, generator()))
  guard !c1_inf else { raise @spec.Broken::Weak }
  let pb : Jac = { x: self.x, y: self.y, z: 1N, }
  let (x2, y2, s_inf) = affine(jmul(k, pb))
  guard !s_inf else { raise @spec.Broken::Weak }
  let x2b = x2.to_octets(length=size)
  let y2b = y2.to_octets(length=size)
  let t = kdf_sm3(concat_enc([x2b[:], y2b[:]])[:], plain.length())
  if plain.length() > 0 && all_zero(t[:]) {
    raise @spec.Broken::Weak
  }
  let c2 : Array[Byte] = []
  for i in 0..<plain.length() {
    c2.push((plain[i].to_int() ^ t[i].to_int()).to_byte())
  }
  let c3 = @sm3.hash(concat_enc([x2b[:], plain, y2b[:]])[:])
  let c1 = concat_enc([
    b"\x04"[:],
    c1x.to_octets(length=size)[:],
    c1y.to_octets(length=size)[:],
  ])
  concat_enc([c1[:], c3[:], Bytes::from_array(c2)[:]])
}

///|
/// Encrypt `plain` to `self` using `source` for the ephemeral scalar.
pub fn[S : @moonseed.Source] PublicKey::encrypt(
  self : PublicKey,
  plain : BytesView,
  source : S,
) -> Bytes raise @spec.Broken {
  let bound = (curve.n - 1N).to_octets(length=size)
  for _ in 0..<64 {
    let raw = @moonseed.scalar(bound[:], source) catch {
      _ => raise @spec.Broken::Weak
    }
    let k = BigInt::from_octets(raw[:])
    if k >= 1N && k < curve.n {
      return self.encrypt_with_k(plain, raw[:]) catch { _ => continue }
    }
  }
  raise @spec.Broken::Weak
}

///|
/// Decrypt a `C1 || C3 || C2` ciphertext produced by [`PublicKey::encrypt`].
pub fn PrivateKey::decrypt(
  self : PrivateKey,
  cipher : BytesView,
) -> Bytes raise @spec.Broken {
  guard cipher.length() >= 97 else {
    raise @spec.Broken::Size(want=97, got=cipher.length())
  }
  guard cipher[0] == b'\x04' else { raise @spec.Broken::Tag }
  let c1x = BigInt::from_octets(cipher[1:33])
  let c1y = BigInt::from_octets(cipher[33:65])
  guard c1x < curve.p && c1y < curve.p && on_curve(c1x, c1y) else {
    raise @spec.Broken::Tag
  }
  let c1 : Jac = { x: c1x, y: c1y, z: 1N, }
  let (x2, y2, s_inf) = affine(jmul(self.d, c1))
  guard !s_inf else { raise @spec.Broken::Tag }
  let x2b = x2.to_octets(length=size)
  let y2b = y2.to_octets(length=size)
  let c3 = cipher[65:97]
  let c2 = cipher[97:]
  let t = kdf_sm3(concat_enc([x2b[:], y2b[:]])[:], c2.length())
  if c2.length() > 0 && all_zero(t[:]) {
    raise @spec.Broken::Tag
  }
  let m : Array[Byte] = []
  for i in 0..<c2.length() {
    m.push((c2[i].to_int() ^ t[i].to_int()).to_byte())
  }
  let plain = Bytes::from_array(m)
  let check = @sm3.hash(concat_enc([x2b[:], plain[:], y2b[:]])[:])
  guard @spec.eq(check[:], c3) else { raise @spec.Broken::Tag }
  plain
}
