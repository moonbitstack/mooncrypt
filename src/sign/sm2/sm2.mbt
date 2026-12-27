// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub(all) struct PublicKey {
  x : BigInt
  y : BigInt
}

///|
/// A signing key: a scalar in `[1, n-1]`.
pub struct PrivateKey {
  d : BigInt
}

///|
/// A private key from its 32-byte big-endian encoding.
pub fn PrivateKey::new(bytes : BytesView) -> PrivateKey raise @spec.Broken {
  guard bytes.length() == 32 else {
    raise @spec.Broken::Size(want=32, got=bytes.length())
  }
  PrivateKey::from_big(BigInt::from_octets(bytes))
}

///|
/// A private key from a scalar, refused unless it is in range.
pub fn PrivateKey::from_big(d : BigInt) -> PrivateKey raise @spec.Broken {
  guard d > (0 : BigInt) && d < curve.n - 1 else { raise @spec.Broken::Weak }
  PrivateKey::{ d, }
}

///|
/// A fresh private key, drawn from `source` uniformly in [1, n - 2] as GB/T
/// 32918.1 §6.1 asks, so that 1 + d is invertible when signing.
pub fn[S : @moonseed.Source] PrivateKey::generate(
  source : S,
) -> PrivateKey raise @moonseed.Unavailable {
  let bound = (curve.n - 1).to_octets(length=32)
  PrivateKey::{ d: BigInt::from_octets(@moonseed.scalar(bound, source)), }
}

///|
/// The 32-byte big-endian encoding of the scalar.
pub fn PrivateKey::encode(self : PrivateKey) -> Bytes {
  self.d.to_octets(length=32)
}

///|
/// The public point this key signs under.
pub fn PrivateKey::public(self : PrivateKey) -> PublicKey {
  let (x, y, _) = affine(jmul(self.d, generator()))
  { x, y, }
}

///|
/// A public key from a SEC 1 §2.3.3 point: `04 ∥ X ∥ Y` uncompressed, or
/// `02`/`03 ∥ X` compressed. A point off the curve is refused.
pub fn PublicKey::new(point : BytesView) -> PublicKey raise @spec.Broken {
  let (x, y) = if point.length() == 65 && point[0] == b'\x04' {
    (BigInt::from_octets(point[1:33]), BigInt::from_octets(point[33:]))
  } else if point.length() == 33 && (point[0] == b'\x02' || point[0] == b'\x03') {
    let x = BigInt::from_octets(point[1:])
    let yy = field(x * x * x + curve.a * x + curve.b)
    // p ≡ 3 (mod 4), so one exponentiation takes the square root.
    let mut y = yy.pow((curve.p + 1) / 4, modulus=curve.p)
    if (y % 2 == (1 : BigInt)) != (point[0] == b'\x03') {
      y = curve.p - y
    }
    (x, y)
  } else {
    raise @spec.Broken::Size(want=65, got=point.length())
  }
  guard on_curve(x, y) else { raise @spec.Broken::Weak }
  { x, y, }
}

///|
fn on_curve(x : BigInt, y : BigInt) -> Bool {
  x < curve.p &&
  y < curve.p &&
  field(y * y) == field(x * x * x + curve.a * x + curve.b)
}

///|
/// The uncompressed encoding, `04 ∥ X ∥ Y`.
pub fn PublicKey::encode(self : PublicKey) -> Bytes {
  let out : Array[Byte] = [b'\x04']
  for b in self.x.to_octets(length=32) {
    out.push(b)
  }
  for b in self.y.to_octets(length=32) {
    out.push(b)
  }
  Bytes::from_array(out)
}

///|
/// The hash a signature commits to: `SM3(ZA ∥ M)`, where `ZA` binds the
/// identity string, the curve and the public key (GB/T 32918.2 §5.5).
fn digest(key : PublicKey, msg : BytesView, id : BytesView) -> Bytes {
  let h = @sm3.Hasher::new()
  let bits = id.length() * 8
  let entl : Array[Byte] = [(bits >> 8).to_byte(), (bits & 0xFF).to_byte()]
  h.write(Bytes::from_array(entl)[:])
  h.write(id)
  h.write(curve.a.to_octets(length=32)[:])
  h.write(curve.b.to_octets(length=32)[:])
  h.write(curve.gx.to_octets(length=32)[:])
  h.write(curve.gy.to_octets(length=32)[:])
  h.write(key.x.to_octets(length=32)[:])
  h.write(key.y.to_octets(length=32)[:])
  let z = h.finish()
  h.reset()
  h.write(z[:])
  h.write(msg)
  h.finish()
}

///|
/// The deterministic nonce of RFC 6979 §3.2, over SM3: an HMAC-DRBG seeded with
/// the private scalar and the digest.
///
/// SM2 itself asks for a random `k`. Deriving it instead removes the one place
/// where a bad random number hands over the key, which is the same trade ECDSA
/// makes here.
priv struct Nonce {
  mut k : Bytes
  mut v : Bytes
}

///|
fn Nonce::new(secret : BytesView, digest : BytesView) -> Nonce {
  let mut k : Bytes = Bytes::from_array(Array::make(32, b'\x00'))
  let mut v : Bytes = Bytes::from_array(Array::make(32, b'\x01'))
  k = @hmac.mac(
    k[:],
    join(join(v[:], b"\x00"[:])[:], join(secret, digest)[:]),
    fn() { @sm3.Hasher::new() },
  )
  v = @hmac.mac(k[:], v[:], fn() { @sm3.Hasher::new() })
  k = @hmac.mac(
    k[:],
    join(join(v[:], b"\x01"[:])[:], join(secret, digest)[:]),
    fn() { @sm3.Hasher::new() },
  )
  v = @hmac.mac(k[:], v[:], fn() { @sm3.Hasher::new() })
  { k, v, }
}

///|
fn Nonce::next(self : Nonce) -> BigInt {
  let v = @hmac.mac(self.k[:], self.v[:], fn() { @sm3.Hasher::new() })
  let candidate = BigInt::from_octets(v[:])
  self.v = v
  candidate
}

///|
fn Nonce::retry(self : Nonce) -> Unit {
  self.k = @hmac.mac(self.k[:], join(self.v[:], b"\x00"[:]), fn() {
    @sm3.Hasher::new()
  })
  self.v = @hmac.mac(self.k[:], self.v[:], fn() { @sm3.Hasher::new() })
}

///|
fn join(a : BytesView, b : BytesView) -> Bytes {
  let out : Array[Byte] = []
  for i in 0..<a.length() {
    out.push(a[i])
  }
  for i in 0..<b.length() {
    out.push(b[i])
  }
  Bytes::from_array(out)
}

///|
/// Sign `msg`, bound to `id`. The signature is `r ∥ s`, thirty-two bytes each.
///
/// The identity is part of what is signed, so a signature made under one `id`
/// does not verify under another — which is what stops a signature from being
/// lifted from one protocol into a different one.
pub fn PrivateKey::sign_with(
  self : PrivateKey,
  msg : BytesView,
  id~ : BytesView = default_id[:],
) -> Bytes {
  let key = self.public()
  let e = BigInt::from_octets(digest(key, msg, id)[:])
  let drbg = Nonce::new(
    self.d.to_octets(length=32)[:],
    e.to_octets(length=32)[:],
  )
  let one : BigInt = 1
  let inverse = @ec.inv(one + self.d, curve.n)
  for _ in 0..<64 {
    let k = drbg.next()
    if k <= (0 : BigInt) || k >= curve.n {
      drbg.retry()
      continue
    }
    let (x1, _, zero) = affine(jmul(k, generator()))
    if zero {
      drbg.retry()
      continue
    }
    let r = order(e + x1)
    if r == (0 : BigInt) || r + k == curve.n {
      drbg.retry()
      continue
    }
    let s = order(inverse * (k - r * self.d))
    if s == (0 : BigInt) {
      drbg.retry()
      continue
    }
    let out : Array[Byte] = []
    for b in r.to_octets(length=32) {
      out.push(b)
    }
    for b in s.to_octets(length=32) {
      out.push(b)
    }
    return Bytes::from_array(out)
  }
  abort("sm2: no usable nonce after 64 attempts, which cannot happen")
}

///|
/// Check `sig` against `msg` and `id`. A malformed signature is a `false`
/// answer, not an error: it is an expected thing for the peer to send.
pub fn PublicKey::verify_with(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
  id~ : BytesView = default_id[:],
) -> Bool {
  guard sig.length() == 64 else { return false }
  let r = BigInt::from_octets(sig[0:32])
  let s = BigInt::from_octets(sig[32:])
  if r <= (0 : BigInt) || r >= curve.n {
    return false
  }
  if s <= (0 : BigInt) || s >= curve.n {
    return false
  }
  let t = order(r + s)
  if t == (0 : BigInt) {
    return false
  }
  let e = BigInt::from_octets(digest(self, msg, id)[:])
  let (x1, _, zero) = affine(
    jadd(jmul(s, generator()), jmul(t, { x: self.x, y: self.y, z: 1, })),
  )
  if zero {
    return false
  }
  order(e + x1) == r
}

///|

///|
pub extend PrivateKey with @spec.Signer::{sign}

///|
/// The default identity, so a signer can be used wherever a `Signer` is
/// expected without naming one.
pub impl @spec.Signer for PrivateKey with fn sign(
  self : PrivateKey,
  msg : BytesView,
) -> Bytes {
  self.sign_with(msg)
}

///|

///|
pub extend PublicKey with @spec.Verifier::{verify}

///|
pub impl @spec.Verifier for PublicKey with fn verify(
  self : PublicKey,
  msg : BytesView,
  sig : BytesView,
) -> Bool {
  self.verify_with(msg, sig)
}
