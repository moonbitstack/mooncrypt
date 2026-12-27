// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// The key length in bytes. Eight, but only 56 of the 64 bits are key material:
/// the low bit of every byte is a parity bit that DES ignores.
pub let key_size : Int32 = 8

///|
/// The block length in bytes.
pub let block : Int32 = 8

///|
/// The Triple DES key length in bytes: three DES keys, used encrypt-decrypt-encrypt.
pub let triple_key_size : Int32 = 24

///|
/// A DES key, expanded into its sixteen forty-eight-bit round keys.
pub struct Cipher {
  rk : FixedArray[UInt64]
}

///|
/// A Triple DES key: three DES keys, applied in the order E-D-E.
pub struct TripleDes {
  first : Cipher
  second : Cipher
  third : Cipher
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
/// Apply a bit-permutation table: bit `i` of the output is bit `table[i]` of the
/// input, counting from one at the most significant end.
///
/// That one-based, most-significant-first numbering is straight out of FIPS 46-3
/// and is why this reads nothing like the rest of the code — the tables were
/// published in those terms and translating them would only add a chance of
/// getting it wrong.
fn permute(
  input : UInt64,
  table : FixedArray[Int32],
  in_bits : Int32,
) -> UInt64 {
  let mut out = 0UL
  for i in 0..<table.length() {
    out = (out << 1) | ((input >> (in_bits - table[i])) & 1UL)
  }
  out
}

///|
/// The sixteen round keys of FIPS 46-3 §3.2: permute the key to 56 bits, split it
/// in half, rotate the halves by the schedule, and squeeze each pair through PC-2.
pub fn Cipher::new(key : BytesView) -> Cipher raise @spec.Broken {
  guard key.length() == key_size else {
    raise Size(want=key_size, got=key.length())
  }
  let pc1 = permute(be64(key, 0), pc1_table, 64)
  let mut c = (pc1 >> 28) & 0xFFFFFFFUL
  let mut d = pc1 & 0xFFFFFFFUL
  let rk = FixedArray::make(16, 0UL)
  for i in 0..<16 {
    let by = rotation[i]
    c = ((c << by) | (c >> (28 - by))) & 0xFFFFFFFUL
    d = ((d << by) | (d >> (28 - by))) & 0xFFFFFFFUL
    rk[i] = permute((c << 28) | d, pc2_table, 56)
  }
  { rk, }
}

///|
/// The Feistel function: expand the right half to forty-eight bits, mix in the
/// round key, run the eight substitutions, and permute the result.
///
/// The S-boxes are the only nonlinear part of DES, and the only part that is not
/// a permutation — six bits in, four bits out, so this is where the security
/// lives.
fn f(r : UInt64, k : UInt64) -> UInt64 {
  let e = permute(r, expand_table, 32) ^ k
  let mut mixed = 0UL
  for i in 0..<8 {
    let chunk = ((e >> (42 - 6 * i)) & 0x3FUL).to_int()
    // The outer two bits pick the row, the middle four the column.
    let row = ((chunk >> 4) & 2) | (chunk & 1)
    let col = (chunk >> 1) & 0xF
    mixed = (mixed << 4) | s_boxes[i * 64 + row * 16 + col].to_uint64()
  }
  permute(mixed, p_table, 32)
}

///|
/// Encrypt one 8-byte block.
pub fn Cipher::encrypt(self : Cipher, input : BytesView) -> Bytes {
  guard input.length() == block else {
    abort("des: a block is 8 bytes, not \{input.length()}")
  }
  let ip = permute(be64(input, 0), ip_table, 64)
  let mut l = ip >> 32
  let mut r = ip & 0xFFFFFFFFUL
  for i in 0..<16 {
    let next = l ^ f(r, self.rk[i])
    l = r
    r = next
  }
  // The halves are swapped one last time before the final permutation, which is
  // the same as feeding them in reverse.
  let out : Array[Byte] = []
  put64(out, permute((r << 32) | l, fp_table, 64))
  Bytes::from_array(out)
}

///|
/// Decrypt one 8-byte block: the same cipher with the round keys in reverse.
pub fn Cipher::decrypt(self : Cipher, input : BytesView) -> Bytes {
  guard input.length() == block else {
    abort("des: a block is 8 bytes, not \{input.length()}")
  }
  let ip = permute(be64(input, 0), ip_table, 64)
  let mut l = ip >> 32
  let mut r = ip & 0xFFFFFFFFUL
  for i in 0..<16 {
    let next = l ^ f(r, self.rk[15 - i])
    l = r
    r = next
  }
  let out : Array[Byte] = []
  put64(out, permute((r << 32) | l, fp_table, 64))
  Bytes::from_array(out)
}

///|
/// The block length in bytes.
pub fn Cipher::block(self : Cipher) -> Int32 {
  ignore(self)
  block
}

///|
/// Overwrite the round keys.
///
/// There are sixteen of them, each forty-eight bits, so a whole DES schedule
/// holds nearly the entire key — and unlike the key it is not parity-masked.
pub fn Cipher::wipe(self : Cipher) -> Unit {
  for i in 0..<16 {
    self.rk[i] = 0UL
  }
}

///|
/// Overwrite all three round-key schedules.
pub fn TripleDes::wipe(self : TripleDes) -> Unit {
  self.first.wipe()
  self.second.wipe()
  self.third.wipe()
}

///|
/// Key Triple DES.
///
/// The key is three DES keys and the operation is encrypt with the first, decrypt
/// with the second, encrypt with the third — E-D-E, chosen so that a key of
/// `K ‖ K ‖ K` is exactly single DES and a deployment could be upgraded one
/// endpoint at a time.
pub fn TripleDes::new(key : BytesView) -> TripleDes raise @spec.Broken {
  guard key.length() == triple_key_size else {
    raise Size(want=triple_key_size, got=key.length())
  }
  {
    first: Cipher::new(key[0:8]),
    second: Cipher::new(key[8:16]),
    third: Cipher::new(key[16:24]),
  }
}

///|
/// Key Triple DES from a sixteen-byte key, the two-key form where the third key
/// repeats the first.
///
/// Two-key triple DES gives about 80 bits of security rather than 112, which is
/// why it was deprecated before the three-key form was. It is still what a lot of
/// stored data was encrypted with.
pub fn TripleDes::from_two_keys(
  key : BytesView,
) -> TripleDes raise @spec.Broken {
  guard key.length() == 16 else { raise Size(want=16, got=key.length()) }
  {
    first: Cipher::new(key[0:8]),
    second: Cipher::new(key[8:16]),
    third: Cipher::new(key[0:8]),
  }
}

///|
/// Encrypt one 8-byte block.
pub fn TripleDes::encrypt(self : TripleDes, input : BytesView) -> Bytes {
  self.third.encrypt(self.second.decrypt(self.first.encrypt(input))[:])
}

///|
/// Decrypt one 8-byte block: E-D-E in reverse, which is D-E-D.
pub fn TripleDes::decrypt(self : TripleDes, input : BytesView) -> Bytes {
  self.first.decrypt(self.second.encrypt(self.third.decrypt(input)[:])[:])
}

///|
/// The block length in bytes.
pub fn TripleDes::block(self : TripleDes) -> Int32 {
  ignore(self)
  block
}

///|
pub impl @spec.Block for Cipher with fn block(self) {
  self.block()
}

///|
pub impl @spec.Block for Cipher with fn encrypt(self, input) {
  self.encrypt(input)
}

///|
pub impl @spec.Block for Cipher with fn decrypt(self, input) {
  self.decrypt(input)
}

///|
pub impl @spec.Block for TripleDes with fn block(self) {
  self.block()
}

///|
pub impl @spec.Block for TripleDes with fn encrypt(self, input) {
  self.encrypt(input)
}

///|
pub impl @spec.Block for TripleDes with fn decrypt(self, input) {
  self.decrypt(input)
}

///|
/// Encrypt every [`block`]-byte slice of `input` as an independent block, in
/// order, for both the single and triple DES keys.
pub impl @spec.Block for Cipher with fn encrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.encrypt(b))
}

///|
pub impl @spec.Block for Cipher with fn decrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.decrypt(b))
}

///|
pub impl @spec.Block for TripleDes with fn encrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.encrypt(b))
}

///|
pub impl @spec.Block for TripleDes with fn decrypt_blocks(self, input) {
  @spec.blockwise(input, self.block(), b => self.decrypt(b))
}

// ------------------------------------------------------------------- tables
//
// All from FIPS 46-3. Note that the numbering is one-based and starts at the most
// significant bit, so `58` means "the fifty-eighth bit counted from the left".

///|
/// The initial permutation (FIPS 46-3 §3.2, table IP).
