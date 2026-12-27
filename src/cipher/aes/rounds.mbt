// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn add_round_key(
  q : FixedArray[UInt64],
  skey : FixedArray[UInt64],
  at : Int32,
) -> Unit {
  for i in 0..<8 {
    q[i] = q[i] ^ skey[at + i]
  }
}

///|
/// `shift_rows` from `aes_ct64_enc.c`: the row rotation is a mask-and-shift on
/// each bit plane.
fn shift_rows(q : FixedArray[UInt64]) -> Unit {
  for i in 0..<8 {
    let x = q[i]
    q[i] = (x & 0x000000000000FFFFUL) |
      ((x & 0x00000000FFF00000UL) >> 4) |
      ((x & 0x00000000000F0000UL) << 12) |
      ((x & 0x0000FF0000000000UL) >> 8) |
      ((x & 0x000000FF00000000UL) << 8) |
      ((x & 0xF000000000000000UL) >> 12) |
      ((x & 0x0FFF000000000000UL) << 4)
  }
}

///|
/// `inv_shift_rows` from `aes_ct64_dec.c`.
fn inv_shift_rows(q : FixedArray[UInt64]) -> Unit {
  for i in 0..<8 {
    let x = q[i]
    q[i] = (x & 0x000000000000FFFFUL) |
      ((x & 0x000000000FFF0000UL) << 4) |
      ((x & 0x00000000F0000000UL) >> 12) |
      ((x & 0x000000FF00000000UL) << 8) |
      ((x & 0x0000FF0000000000UL) >> 8) |
      ((x & 0x000F000000000000UL) << 12) |
      ((x & 0xFFF0000000000000UL) >> 4)
  }
}

///|
/// The 32-bit halves swapped.
fn rotr32(x : UInt64) -> UInt64 {
  (x << 32) | (x >> 32)
}

///|
/// `mix_columns` from `aes_ct64_enc.c`.
fn mix_columns(q : FixedArray[UInt64]) -> Unit {
  let q0 = q[0]
  let q1 = q[1]
  let q2 = q[2]
  let q3 = q[3]
  let q4 = q[4]
  let q5 = q[5]
  let q6 = q[6]
  let q7 = q[7]
  let r0 = (q0 >> 16) | (q0 << 48)
  let r1 = (q1 >> 16) | (q1 << 48)
  let r2 = (q2 >> 16) | (q2 << 48)
  let r3 = (q3 >> 16) | (q3 << 48)
  let r4 = (q4 >> 16) | (q4 << 48)
  let r5 = (q5 >> 16) | (q5 << 48)
  let r6 = (q6 >> 16) | (q6 << 48)
  let r7 = (q7 >> 16) | (q7 << 48)
  q[0] = q7 ^ r7 ^ r0 ^ rotr32(q0 ^ r0)
  q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ rotr32(q1 ^ r1)
  q[2] = q1 ^ r1 ^ r2 ^ rotr32(q2 ^ r2)
  q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ rotr32(q3 ^ r3)
  q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ rotr32(q4 ^ r4)
  q[5] = q4 ^ r4 ^ r5 ^ rotr32(q5 ^ r5)
  q[6] = q5 ^ r5 ^ r6 ^ rotr32(q6 ^ r6)
  q[7] = q6 ^ r6 ^ r7 ^ rotr32(q7 ^ r7)
}

///|
/// `inv_mix_columns` from `aes_ct64_dec.c`.
fn inv_mix_columns(q : FixedArray[UInt64]) -> Unit {
  let q0 = q[0]
  let q1 = q[1]
  let q2 = q[2]
  let q3 = q[3]
  let q4 = q[4]
  let q5 = q[5]
  let q6 = q[6]
  let q7 = q[7]
  let r0 = (q0 >> 16) | (q0 << 48)
  let r1 = (q1 >> 16) | (q1 << 48)
  let r2 = (q2 >> 16) | (q2 << 48)
  let r3 = (q3 >> 16) | (q3 << 48)
  let r4 = (q4 >> 16) | (q4 << 48)
  let r5 = (q5 >> 16) | (q5 << 48)
  let r6 = (q6 >> 16) | (q6 << 48)
  let r7 = (q7 >> 16) | (q7 << 48)
  q[0] = q5 ^ q6 ^ q7 ^ r0 ^ r5 ^ r7 ^ rotr32(q0 ^ q5 ^ q6 ^ r0 ^ r5)
  q[1] = q0 ^ q5 ^ r0 ^ r1 ^ r5 ^ r6 ^ r7 ^ rotr32(q1 ^ q5 ^ q7 ^ r1 ^ r5 ^ r6)
  q[2] = q0 ^ q1 ^ q6 ^ r1 ^ r2 ^ r6 ^ r7 ^ rotr32(q0 ^ q2 ^ q6 ^ r2 ^ r6 ^ r7)
  q[3] = q0 ^
    q1 ^
    q2 ^
    q5 ^
    q6 ^
    r0 ^
    r2 ^
    r3 ^
    r5 ^
    rotr32(q0 ^ q1 ^ q3 ^ q5 ^ q6 ^ q7 ^ r0 ^ r3 ^ r5 ^ r7)
  q[4] = q1 ^
    q2 ^
    q3 ^
    q5 ^
    r1 ^
    r3 ^
    r4 ^
    r5 ^
    r6 ^
    r7 ^
    rotr32(q1 ^ q2 ^ q4 ^ q5 ^ q7 ^ r1 ^ r4 ^ r5 ^ r6)
  q[5] = q2 ^
    q3 ^
    q4 ^
    q6 ^
    r2 ^
    r4 ^
    r5 ^
    r6 ^
    r7 ^
    rotr32(q2 ^ q3 ^ q5 ^ q6 ^ r2 ^ r5 ^ r6 ^ r7)
  q[6] = q3 ^
    q4 ^
    q5 ^
    q7 ^
    r3 ^
    r5 ^
    r6 ^
    r7 ^
    rotr32(q3 ^ q4 ^ q6 ^ q7 ^ r3 ^ r6 ^ r7)
  q[7] = q4 ^ q5 ^ q6 ^ r4 ^ r6 ^ r7 ^ rotr32(q4 ^ q5 ^ q7 ^ r4 ^ r7)
}

///|
/// `br_aes_ct64_bitslice_encrypt` from `aes_ct64_enc.c`.
fn encrypt_planes(
  rounds : Int32,
  skey : FixedArray[UInt64],
  q : FixedArray[UInt64],
) -> Unit {
  let r = rounds
  add_round_key(q, skey, 0)
  for u in 1..<r {
    bitslice_sbox(q)
    shift_rows(q)
    mix_columns(q)
    add_round_key(q, skey, u * 8)
  }
  bitslice_sbox(q)
  shift_rows(q)
  add_round_key(q, skey, r * 8)
}

///|
/// `br_aes_ct64_bitslice_decrypt` from `aes_ct64_dec.c`.
fn decrypt_planes(
  rounds : Int32,
  skey : FixedArray[UInt64],
  q : FixedArray[UInt64],
) -> Unit {
  let r = rounds
  add_round_key(q, skey, r * 8)
  let mut u = r - 1
  while u > 0 {
    inv_shift_rows(q)
    bitslice_inv_sbox(q)
    add_round_key(q, skey, u * 8)
    inv_mix_columns(q)
    u = u - 1
  }
  inv_shift_rows(q)
  bitslice_inv_sbox(q)
  add_round_key(q, skey, 0)
}

///|
/// `sub_word` from `aes_ct64.c`: one word through the S-box, used by the key
/// expansion so the schedule has no table lookup either.
fn sub_word(x : UInt64) -> UInt64 {
  let q = FixedArray::make(8, 0UL)
  q[0] = x
  transpose(q)
  bitslice_sbox(q)
  transpose(q)
  q[0] & 0xFFFFFFFFUL
}

///|
/// `br_aes_ct64_keysched` and `br_aes_ct64_skey_expand`: the round keys in the
/// bit-plane layout, (rounds + 1) * 8 words. Every key bit is mixed with XOR,
/// rotation and the same circuit, so the schedule is constant-time too.
fn round_keys(key : BytesView) -> (Int32, FixedArray[UInt64]) {
  let key_len = key.length()
  let rounds = match key_len {
    16 => 10
    24 => 12
    _ => 14
  }
  let nk = key_len / 4
  let nkf = (rounds + 1) * 4
  let skey = FixedArray::make(60, 0UL)
  for i in 0..<nk {
    let at = i * 4
    skey[i] = key[at].to_int().to_uint64() |
      (key[at + 1].to_int().to_uint64() << 8) |
      (key[at + 2].to_int().to_uint64() << 16) |
      (key[at + 3].to_int().to_uint64() << 24)
  }
  let mut tmp = skey[nk - 1]
  let mut j = 0
  let mut k = 0
  for i in nk..<nkf {
    if j == 0 {
      tmp = ((tmp << 24) | (tmp >> 8)) & 0xFFFFFFFFUL
      tmp = sub_word(tmp) ^ round_constant[k].to_uint64()
    } else if nk > 6 && j == 4 {
      tmp = sub_word(tmp)
    }
    tmp = tmp ^ skey[i - nk]
    skey[i] = tmp
    j = j + 1
    if j == nk {
      j = 0
      k = k + 1
    }
  }
  let comp = FixedArray::make((rounds + 1) * 2, 0UL)
  let mut at = 0
  for i in 0..<(nkf / 4) {
    let (q0, q1) = interleave_words(
      skey[i * 4],
      skey[i * 4 + 1],
      skey[i * 4 + 2],
      skey[i * 4 + 3],
    )
    let q = FixedArray::make(8, 0UL)
    q[0] = q0
    q[1] = q0
    q[2] = q0
    q[3] = q0
    q[4] = q1
    q[5] = q1
    q[6] = q1
    q[7] = q1
    transpose(q)
    comp[at] = (q[0] & m1) | (q[1] & m2) | (q[2] & m4) | (q[3] & m8)
    comp[at + 1] = (q[4] & m1) | (q[5] & m2) | (q[6] & m4) | (q[7] & m8)
    at = at + 2
  }
  let enc = FixedArray::make((rounds + 1) * 8, 0UL)
  for u in 0..<((rounds + 1) * 2) {
    let x = comp[u]
    let x0 = x & m1
    let x1 = (x & m2) >> 1
    let x2 = (x & m4) >> 2
    let x3 = (x & m8) >> 3
    enc[u * 4] = (x0 << 4) - x0
    enc[u * 4 + 1] = (x1 << 4) - x1
    enc[u * 4 + 2] = (x2 << 4) - x2
    enc[u * 4 + 3] = (x3 << 4) - x3
  }
  (rounds, enc)
}

///|
/// Run `input` (a whole number of blocks) through four blocks at a time. The
/// last group is zero-padded and only the input's own bytes are returned.
fn run(
  rounds : Int32,
  skey : FixedArray[UInt64],
  input : BytesView,
  decrypt : Bool,
) -> Bytes {
  let n = input.length()
  let out = Array::make(n, b'\x00')
  let mut at = 0
  while at < n {
    let take = if n - at >= 64 { 64 } else { n - at }
    let buf = FixedArray::make(64, b'\x00')
    for i in 0..<take {
      buf[i] = input[at + i]
    }
    let q = FixedArray::make(8, 0UL)
    for i in 0..<4 {
      let (a, b) = interleave_in(buf, i * 16)
      q[i] = a
      q[i + 4] = b
    }
    transpose(q)
    if decrypt {
      decrypt_planes(rounds, skey, q)
    } else {
      encrypt_planes(rounds, skey, q)
    }
    transpose(q)
    for i in 0..<4 {
      interleave_out(q[i], q[i + 4], buf, i * 16)
    }
    for i in 0..<take {
      out[at + i] = buf[i]
    }
    at = at + take
  }
  Bytes::from_array(out)
}
