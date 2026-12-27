// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BLS12-381 G1 group (`y^2 = x^3 + 4` over `Fp`) and RFC 9380 `hash_to_g1`.

///|
struct G1Point {
  x : BigInt
  y : BigInt
  infinity : Bool
}

///|
pub fn G1Point::identity() -> G1Point {
  { x: 0N, y: 0N, infinity: true, }
}

///|
pub fn G1Point::generator() -> G1Point {
  {
    x: @big.hex(
      "17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb",
    ),
    y: @big.hex(
      "08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1",
    ),
    infinity: false,
  }
}

///|
pub fn G1Point::equal(self : G1Point, other : G1Point) -> Bool {
  if self.infinity && other.infinity {
    return true
  }
  if self.infinity != other.infinity {
    return false
  }
  self.x == other.x && self.y == other.y
}

///|
pub fn G1Point::neg(self : G1Point) -> G1Point {
  if self.infinity {
    self
  } else {
    { x: self.x, y: fp(0N - self.y), infinity: false, }
  }
}

///|
pub fn G1Point::double(self : G1Point) -> G1Point {
  if self.infinity || self.y == 0N {
    return G1Point::identity()
  }
  let lam = fp(3N * self.x * self.x * fp_inv(fp(2N * self.y)))
  let x3 = fp(lam * lam - 2N * self.x)
  let y3 = fp(lam * (self.x - x3) - self.y)
  { x: x3, y: y3, infinity: false, }
}

///|
pub fn G1Point::add(self : G1Point, other : G1Point) -> G1Point {
  if self.infinity {
    return other
  }
  if other.infinity {
    return self
  }
  if self.x == other.x {
    if fp(self.y + other.y) == 0N {
      return G1Point::identity()
    }
    return self.double()
  }
  let lam = fp((other.y - self.y) * fp_inv(fp(other.x - self.x)))
  let x3 = fp(lam * lam - self.x - other.x)
  let y3 = fp(lam * (self.x - x3) - self.y)
  { x: x3, y: y3, infinity: false, }
}

///|
pub fn G1Point::mul(self : G1Point, scalar : BigInt) -> G1Point {
  let mut s = scalar % r
  if s < 0N {
    s = s + r
  }
  let mut acc = G1Point::identity()
  let mut cur = self
  while s > 0N {
    if (s & 1N) == 1N {
      acc = acc.add(cur)
    }
    cur = cur.double()
    s = s >> 1
  }
  acc
}

///|
/// Compressed 48-byte ZCash/IETF G1 encoding.
pub fn G1Point::encode(self : G1Point) -> Bytes {
  if self.infinity {
    let out = Array::make(48, b'\x00')
    out[0] = b'\xc0'
    return Bytes::from_array(out)
  }
  let raw = self.x.to_octets(length=48).to_array()
  raw[0] = raw[0] | b'\x80'
  if self.y > q - self.y {
    raw[0] = raw[0] | b'\x20'
  }
  Bytes::from_array(raw)
}

///|
/// Decode a 48-byte compressed G1 point, checking curve membership.
pub fn G1Point::decode(bytes : BytesView) -> G1Point raise @spec.Broken {
  guard bytes.length() == 48 else {
    raise @spec.Broken::Size(want=48, got=bytes.length())
  }
  let flags = bytes[0].to_int()
  guard (flags & 0x80) != 0 else { raise @spec.Broken::Weak }
  if (flags & 0x40) != 0 {
    return G1Point::identity()
  }
  let want_high = (flags & 0x20) != 0
  let raw = bytes.to_array()
  raw[0] = (flags & 0x1F).to_byte()
  let x = BigInt::from_octets(Bytes::from_array(raw)[:])
  guard x < q else { raise @spec.Broken::Weak }
  let rhs = fp(x * x * x + 4N)
  match fp_sqrt(rhs) {
    None => raise @spec.Broken::Weak
    Some(y0) => {
      let y = if (y0 > q - y0) == want_high { y0 } else { q - y0 }
      { x, y, infinity: false, }
    }
  }
}

///|
fn i2osp2_bls(n : Int32) -> Bytes {
  Bytes::from_array([((n >> 8) & 0xFF).to_byte(), (n & 0xFF).to_byte()])
}

///|
fn concat_bls(parts : Array[BytesView]) -> Bytes {
  let buf = Buffer()
  for p in parts {
    buf.write_bytesview(p)
  }
  buf.to_bytes()
}

///|
/// RFC 9380 `expand_message_xmd` with SHA-256.
fn expand_xmd_sha256(msg : BytesView, dst : BytesView, len : Int32) -> Bytes {
  let b = 32
  let ell = (len + b - 1) / b
  let dst_prime = concat_bls([
    dst,
    Bytes::from_array([dst.length().to_byte()])[:],
  ])
  let z_pad = Bytes::make(64, b'\x00')
  let msg_prime = concat_bls([
    z_pad[:],
    msg,
    i2osp2_bls(len)[:],
    b"\x00"[:],
    dst_prime[:],
  ])
  let b0 = @sha2.hash(msg_prime[:], kind=@sha2.Sha256)
  let b1 = @sha2.hash(
    concat_bls([b0[:], b"\x01"[:], dst_prime[:]])[:],
    kind=@sha2.Sha256,
  )
  let out = Buffer(capacity=len)
  out.write_bytesview(b1[:])
  let mut prev = b1
  for i in 2..<=ell {
    let xored : FixedArray[Byte] = FixedArray::make(b, b'\x00')
    for j in 0..<b {
      xored[j] = b0[j] ^ prev[j]
    }
    let bi = @sha2.hash(
      concat_bls([
        Bytes::from_array(xored[:])[:],
        Bytes::from_array([i.to_byte()])[:],
        dst_prime[:],
      ])[:],
      kind=@sha2.Sha256,
    )
    out.write_bytesview(bi[:])
    prev = bi
  }
  out.to_bytes()[0:len].to_owned()
}

///|
/// Deterministic map from an `Fp` element to a point in `G1` (try-and-increment + cofactor clear).
fn map_to_g1(u : BigInt) -> G1Point {
  let mut x = fp(u)
  while true {
    let rhs = fp(x * x * x + 4N)
    match fp_sqrt(rhs) {
      Some(y0) => {
        let y = if y0 > q - y0 { q - y0 } else { y0 }
        let p : G1Point = { x, y, infinity: false, }
        // Clear G1 cofactor h1 = 0x396c8c005555e1568c00aaab0000aaab
        let h1 = @big.hex("396c8c005555e1568c00aaab0000aaab")
        let mut acc = G1Point::identity()
        let mut cur = p
        let mut k = h1
        while k > 0N {
          if (k & 1N) == 1N {
            acc = acc.add(cur)
          }
          cur = cur.double()
          k = k >> 1
        }
        return acc
      }
      None => x = fp(x + 1N)
    }
  }
  G1Point::identity()
}

///|
/// Hash an arbitrary message and domain-separation tag to `G1` (RFC 9380 `expand_message_xmd`).
pub fn hash_to_g1(msg : BytesView, dst : BytesView) -> G1Point {
  let uniform = expand_xmd_sha256(msg, dst, 128)
  let u0 = BigInt::from_octets(uniform[0:64]) % q
  let u1 = BigInt::from_octets(uniform[64:128]) % q
  map_to_g1(u0).add(map_to_g1(u1))
}
