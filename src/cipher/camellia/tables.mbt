// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The block length in bytes. Camellia is defined for one block size only; the
/// key is what varies, over 128, 192 or 256 bits.
pub let block : Int32 = 16

///|
/// Sigma1 through Sigma6 (RFC 3713 §2.2): the six constants the key schedule
/// feeds to the round function as if they were subkeys. They are the first 128
/// bits of the SHA-256 initial values and their bitwise complements, which is
/// why they look like the middle of a hash function.
let sigma : FixedArray[UInt64] = [
  0xA09E667F3BCC908BUL, 0xB67AE8584CAA73B2UL, 0xC6EF372FE94F82BEUL, 0x54FF53A5F1D36F1CUL,
  0x10E527FADE682D1DUL, 0xB05688C2B3E6C1FDUL,
]

///|
/// SBOX1 (RFC 3713 §2.4.2).
///
/// The other three boxes are not written out: the RFC defines them as rotations
/// of this one, and deriving them is both shorter and impossible to get subtly
/// wrong in a transcription.
let sbox1 : FixedArray[Byte] = [
  112, 130, 44, 236, 179, 39, 192, 229, 228, 133, 87, 53, 234, 12, 174, 65, //
   35, 239, 107, 147, 69, 25, 165, 33, 237, 14, 79, 78, 29, 101, 146, 189, //
   134, 184, 175, 143, 124, 235, 31, 206, 62, 48, 220, 95, 94, 197, 11, 26, //
   166, 225, 57, 202, 213, 71, 93, 61, 217, 1, 90, 214, 81, 86, 108, 77, //
   139, 13, 154, 102, 251, 204, 176, 45, 116, 18, 43, 32, 240, 177, 132, 153, //
   223, 76, 203, 194, 52, 126, 118, 5, 109, 183, 169, 49, 209, 23, 4, 215, //
   20, 88, 58, 97, 222, 27, 17, 28, 50, 15, 156, 22, 83, 24, 242, 34, //
   254, 68, 207, 178, 195, 181, 122, 145, 36, 8, 232, 168, 96, 252, 105, 80, //
   170, 208, 160, 125, 161, 137, 98, 151, 84, 91, 30, 149, 224, 255, 100, 210, //
   16, 196, 0, 72, 163, 247, 117, 219, 138, 3, 230, 218, 9, 63, 221, 148, //
   135, 92, 131, 2, 205, 74, 144, 51, 115, 103, 246, 243, 157, 127, 191, 226, //
   82, 155, 216, 38, 200, 55, 198, 59, 129, 150, 111, 75, 19, 190, 99, 46, //
   233, 121, 167, 140, 159, 110, 188, 142, 41, 245, 249, 182, 47, 253, 180, 89, //
   120, 152, 6, 106, 231, 70, 113, 186, 212, 37, 171, 66, 136, 162, 141, 250, //
   114, 7, 185, 85, 248, 238, 172, 10, 54, 73, 42, 104, 60, 56, 241, 164, //
   64, 40, 211, 123, 187, 201, 67, 193, 21, 227, 173, 244, 119, 199, 128, 158,
]

///|
/// A 128-bit value, as the two halves the key schedule rotates.
///
/// Camellia derives every subkey by rotating a 128-bit word by an odd number of
/// bits and taking one half of it, so this is the type the schedule is actually
/// written in terms of — a single `UInt64` would lose half the rotations.
priv struct Wide {
  hi : UInt64
  lo : UInt64
}

///|
/// A Camellia key, with both directions already scheduled.
///
/// Decryption uses the same network as encryption with every list reversed, so
/// the two schedules are built once here and the entry point is all that differs
/// between [`encrypt`] and [`decrypt`].
pub struct Cipher {
  kw : FixedArray[UInt64]
  k : FixedArray[UInt64]
  ke : FixedArray[UInt64]
  back_kw : FixedArray[UInt64]
  back_k : FixedArray[UInt64]
  back_ke : FixedArray[UInt64]
}

///|
fn be64(b : BytesView, at : Int32) -> UInt64 {
  let mut out = 0UL
  for i in 0..<8 {
    out = (out << 8) | b[at + i].to_uint64()
  }
  out
}

///|
fn put64(out : Array[Byte], value : UInt64) -> Unit {
  for i in 0..<8 {
    out.push(((value >> (56 - 8 * i)) & 0xFFUL).to_byte())
  }
}

///|
fn rotl(x : UInt32, n : Int32) -> UInt32 {
  (x << n) | (x >> (32 - n))
}

///|
/// An eight-bit rotation, which is all the derivation of SBOX2, SBOX3 and SBOX4
/// needs.
fn rotl8(x : UInt32, n : Int32) -> UInt32 {
  ((x << n) | (x >> (8 - n))) & 0xFF
}

///|
/// SBOX1.
fn box1(x : UInt32) -> UInt32 {
  (sbox1[(x & 0xFFU).reinterpret_as_int()].to_int() & 0xFF).reinterpret_as_uint()
}

///|
/// SBOX2: SBOX1's output rotated left by one.
fn box2(x : UInt32) -> UInt32 {
  rotl8(box1(x), 1)
}

///|
/// SBOX3: SBOX1's output rotated left by seven — equivalently, right by one.
fn box3(x : UInt32) -> UInt32 {
  rotl8(box1(x), 7)
}

///|
/// SBOX4: SBOX1's input rotated left by one.
fn box4(x : UInt32) -> UInt32 {
  box1(rotl8(x & 0xFF, 1))
}

///|
/// One byte of a 64-bit word, counting from the most significant end.
fn byte_at(v : UInt64, n : Int32) -> UInt32 {
  ((v >> n) & 0xFFUL).to_uint()
}

///|
/// The round function (RFC 3713 §2.4.1): add the subkey, substitute, then diffuse
/// with a byte permutation in which every output byte is the exclusive or of six
/// or seven input bytes.
///
/// That permutation is what makes this a Feistel round rather than a shuffle: it
/// spreads one changed S-box output across seven bytes of the next round's input,
/// which is the diffusion the FIPS 46-3 permutation table gives DES but far
/// stronger.
