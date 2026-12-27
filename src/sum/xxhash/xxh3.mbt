// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn mix16(
  input : BytesView,
  in_at : Int32,
  secret : BytesView,
  sec_at : Int32,
  seed : UInt64,
) -> UInt64 {
  let lo = read_le64_view(input, in_at)
  let hi = read_le64_view(input, in_at + 8)
  mul128_fold64(
    lo ^ (read_le64_view(secret, sec_at) + seed),
    hi ^ (read_le64_view(secret, sec_at + 8) - seed),
  )
}

///|
fn mix32(
  acc_lo : UInt64,
  acc_hi : UInt64,
  input : BytesView,
  in1 : Int32,
  in2 : Int32,
  secret : BytesView,
  sec_at : Int32,
  seed : UInt64,
) -> (UInt64, UInt64) {
  let mut lo = acc_lo + mix16(input, in1, secret, sec_at, seed)
  lo = lo ^ (read_le64_view(input, in2) + read_le64_view(input, in2 + 8))
  let mut hi = acc_hi + mix16(input, in2, secret, sec_at + 16, seed)
  hi = hi ^ (read_le64_view(input, in1) + read_le64_view(input, in1 + 8))
  (lo, hi)
}

///|
fn derive_secret(seed : UInt64) -> Bytes {
  let out = FixedArray::make(secret_default_len, b'\x00')
  let rounds = secret_default_len / 16
  let base = default_secret[:]
  for i in 0..<rounds {
    let at = i * 16
    write_le64_arr(out, at, read_le64_view(base, at) + seed)
    write_le64_arr(out, at + 8, read_le64_view(base, at + 8) - seed)
  }
  Bytes::from_array(out)
}

///|
fn copy_secret(secret : BytesView) -> Bytes raise @spec.Broken {
  if secret.length() < secret_min_len {
    raise @spec.Broken::Size(want=secret_min_len, got=secret.length())
  }
  secret.to_owned()
}

///|
fn init_accs(acc : FixedArray[UInt64]) -> Unit {
  acc[0] = prime32_3
  acc[1] = prime64_1
  acc[2] = prime64_2
  acc[3] = prime64_3
  acc[4] = prime64_4
  acc[5] = prime32_2
  acc[6] = prime64_5
  acc[7] = prime32_1
}

///|
fn accumulate_stripe(
  acc : FixedArray[UInt64],
  input : FixedArray[Byte],
  in_at : Int32,
  secret : BytesView,
  sec_at : Int32,
) -> Unit {
  for lane in 0..<8 {
    let val = read_le64_arr(input, in_at + lane * 8)
    let key = val ^ read_le64_view(secret, sec_at + lane * 8)
    acc[lane ^ 1] = acc[lane ^ 1] + val
    acc[lane] = acc[lane] + (key & low32) * (key >> 32)
  }
}

///|
fn scramble_acc(acc : FixedArray[UInt64], secret : BytesView) -> Unit {
  let sec_at = secret.length() - stripe_len
  for lane in 0..<8 {
    let key = read_le64_view(secret, sec_at + lane * 8)
    let x = acc[lane] ^ (acc[lane] >> 47) ^ key
    acc[lane] = x * prime32_1
  }
}

///|
fn merge_accs(
  acc : FixedArray[UInt64],
  secret : BytesView,
  sec_at : Int32,
  start : UInt64,
) -> UInt64 {
  let mut h = start
  for i in 0..<4 {
    h = h +
      mul128_fold64(
        acc[2 * i] ^ read_le64_view(secret, sec_at + i * 16),
        acc[2 * i + 1] ^ read_le64_view(secret, sec_at + i * 16 + 8),
      )
  }
  xxh3_avalanche(h)
}

///|
fn short_64(input : BytesView, secret : BytesView, seed : UInt64) -> UInt64 {
  let len = input.length()
  if len == 0 {
    return xxh64_avalanche(
      seed ^ (read_le64_view(secret, 56) ^ read_le64_view(secret, 64)),
    )
  }
  if len <= 3 {
    let c1 = input[0].to_uint().to_uint64()
    let c2 = input[len >> 1].to_uint().to_uint64()
    let c3 = input[len - 1].to_uint().to_uint64()
    let combined = (c1 << 16) |
      (c2 << 24) |
      c3 |
      (len.reinterpret_as_uint().to_uint64() << 8)
    let bitflip = (read_le32_view(secret, 0) ^ read_le32_view(secret, 4)) + seed
    return xxh64_avalanche(combined ^ bitflip)
  }
  if len <= 8 {
    let s = seed ^ (swap32(seed & low32) << 32)
    let in1 = read_le32_view(input, 0)
    let in2 = read_le32_view(input, len - 4)
    let bitflip = (read_le64_view(secret, 8) ^ read_le64_view(secret, 16)) - s
    let in64 = in2 + (in1 << 32)
    return rrmxmx(in64 ^ bitflip, len.to_uint64())
  }
  if len <= 16 {
    let bf1 = (read_le64_view(secret, 24) ^ read_le64_view(secret, 32)) + seed
    let bf2 = (read_le64_view(secret, 40) ^ read_le64_view(secret, 48)) - seed
    let lo = read_le64_view(input, 0) ^ bf1
    let hi = read_le64_view(input, len - 8) ^ bf2
    let acc = len.to_uint64() + swap64(lo) + hi + mul128_fold64(lo, hi)
    return xxh3_avalanche(acc)
  }
  if len <= 128 {
    let mut acc = len.to_uint64() * prime64_1
    let mut i = (len - 1) / 32
    while true {
      acc = acc + mix16(input, 16 * i, secret, 32 * i, seed)
      acc = acc + mix16(input, len - 16 * (i + 1), secret, 32 * i + 16, seed)
      if i == 0 {
        break
      }
      i = i - 1
    }
    return xxh3_avalanche(acc)
  }
  // 129..=240
  let mut acc = len.to_uint64() * prime64_1
  let rounds = len / 16
  for i in 0..<8 {
    acc = acc + mix16(input, 16 * i, secret, 16 * i, seed)
  }
  let mut acc_end = mix16(
    input,
    len - 16,
    secret,
    secret_min_len - midsize_last_offset,
    seed,
  )
  acc = xxh3_avalanche(acc)
  for i in 8..<rounds {
    acc_end = acc_end +
      mix16(input, 16 * i, secret, 16 * (i - 8) + midsize_start_offset, seed)
  }
  xxh3_avalanche(acc + acc_end)
}

///|
fn short_128(
  input : BytesView,
  secret : BytesView,
  seed : UInt64,
) -> (UInt64, UInt64) {
  let len = input.length()
  if len == 0 {
    let bfl = read_le64_view(secret, 64) ^ read_le64_view(secret, 72)
    let bfh = read_le64_view(secret, 80) ^ read_le64_view(secret, 88)
    return (xxh64_avalanche(seed ^ bfh), xxh64_avalanche(seed ^ bfl))
  }
  if len <= 3 {
    let c1 = input[0].to_uint().to_uint64()
    let c2 = input[len >> 1].to_uint().to_uint64()
    let c3 = input[len - 1].to_uint().to_uint64()
    let cl = (c1 << 16) |
      (c2 << 24) |
      c3 |
      (len.reinterpret_as_uint().to_uint64() << 8)
    let ch = turn32(swap32(cl), 13)
    let bfl = (read_le32_view(secret, 0) ^ read_le32_view(secret, 4)) + seed
    let bfh = (read_le32_view(secret, 8) ^ read_le32_view(secret, 12)) - seed
    return (xxh64_avalanche(ch ^ bfh), xxh64_avalanche(cl ^ bfl))
  }
  if len <= 8 {
    let s = seed ^ (swap32(seed & low32) << 32)
    let in_lo = read_le32_view(input, 0)
    let in_hi = read_le32_view(input, len - 4)
    let in64 = in_lo + (in_hi << 32)
    let bf = (read_le64_view(secret, 16) ^ read_le64_view(secret, 24)) + s
    let keyed = in64 ^ bf
    let (m_lo, m_hi0) = mul128(keyed, prime64_1 + (len.to_uint64() << 2))
    let m_hi = m_hi0 + (m_lo << 1)
    let mut lo = m_lo ^ (m_hi >> 3)
    lo = lo ^ (lo >> 35)
    lo = lo * prime_mx2
    lo = lo ^ (lo >> 28)
    let hi = xxh3_avalanche(m_hi)
    return (hi, lo)
  }
  if len <= 16 {
    let bfl = (read_le64_view(secret, 32) ^ read_le64_view(secret, 40)) - seed
    let bfh = (read_le64_view(secret, 48) ^ read_le64_view(secret, 56)) + seed
    let in_lo = read_le64_view(input, 0)
    let in_hi_raw = read_le64_view(input, len - 8)
    let (m_lo0, m_hi0) = mul128(in_lo ^ in_hi_raw ^ bfl, prime64_1)
    let m_lo1 = m_lo0 + ((len - 1).to_uint64() << 54)
    let in_hi = in_hi_raw ^ bfh
    let m_hi = m_hi0 +
      (in_hi & 0xFFFF_FFFF_0000_0000UL) +
      (in_hi & low32) * prime32_2
    let m_lo = m_lo1 ^ swap64(m_hi)
    let (h_lo, h_hi0) = mul128(m_lo, prime64_2)
    let h_hi = h_hi0 + m_hi * prime64_2
    return (xxh3_avalanche(h_hi), xxh3_avalanche(h_lo))
  }
  if len <= 128 {
    let mut lo = len.to_uint64() * prime64_1
    let mut hi = 0UL
    let mut i = (len - 1) / 32
    while true {
      let (nlo, nhi) = mix32(
        lo,
        hi,
        input,
        16 * i,
        len - 16 * (i + 1),
        secret,
        32 * i,
        seed,
      )
      lo = nlo
      hi = nhi
      if i == 0 {
        break
      }
      i = i - 1
    }
    let out_lo = xxh3_avalanche(lo + hi)
    let out_hi = 0UL -
      xxh3_avalanche(
        lo * prime64_1 + hi * prime64_4 + (len.to_uint64() - seed) * prime64_2,
      )
    return (out_hi, out_lo)
  }
  // 129..=240
  let mut lo = len.to_uint64() * prime64_1
  let mut hi = 0UL
  let mut i = 32
  while i < 160 {
    let (nlo, nhi) = mix32(lo, hi, input, i - 32, i - 16, secret, i - 32, seed)
    lo = nlo
    hi = nhi
    i = i + 32
  }
  lo = xxh3_avalanche(lo)
  hi = xxh3_avalanche(hi)
  i = 160
  while i <= len {
    let (nlo, nhi) = mix32(
      lo,
      hi,
      input,
      i - 32,
      i - 16,
      secret,
      midsize_start_offset + i - 160,
      seed,
    )
    lo = nlo
    hi = nhi
    i = i + 32
  }
  let (nlo, nhi) = mix32(
    lo,
    hi,
    input,
    len - 16,
    len - 32,
    secret,
    secret_min_len - midsize_last_offset - 16,
    0UL - seed,
  )
  lo = nlo
  hi = nhi
  let out_lo = xxh3_avalanche(lo + hi)
  let out_hi = 0UL -
    xxh3_avalanche(
      lo * prime64_1 + hi * prime64_4 + (len.to_uint64() - seed) * prime64_2,
    )
  (out_hi, out_lo)
}
