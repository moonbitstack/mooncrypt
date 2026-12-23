///|
/// Clamp an AEAD authentication tag length to `[4, 16]` bytes.
pub fn clamp_tag_len(
  n : Int32,
) -> Int32 where {
  proof_ensure: r => valid_tag_len(r),
} {
  if n < 4 {
    4
  } else if n > 16 {
    16
  } else {
    n
  }
}

///|
/// Compute the remaining cipher byte budget without underflowing zero.
pub fn remaining_cipher_budget(
  used : Int32,
  limit : Int32,
) -> Int32 where {
  proof_require: used >= 0 && limit >= 0 && used <= limit,
  proof_ensure: r => r >= 0 && used + r == limit,
} {
  limit - used
}

///|
/// Verify that a symmetric AES key width is 128, 192, or 256 bits.
pub fn valid_key_bits(
  bits : Int32,
) -> Bool where {
  proof_require: bits == 128 || bits == 192 || bits == 256,
  proof_ensure: r => r,
} {
  bits == 128 || bits == 192 || bits == 256
}
