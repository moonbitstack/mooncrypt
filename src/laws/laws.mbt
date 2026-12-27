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

///|
/// Constant-time `Choice` boolean algebra preserves the `{0, 1}` invariant
/// and satisfies De Morgan's law for negation/conjunction.
pub fn law_ct_choice_boolean_algebra(
  a : Int32,
  b : Int32,
) -> Bool where {
  proof_require: valid_choice(a) && valid_choice(b),
  proof_ensure: r => r,
} {
  let not_a = 1 - a
  let not_b = 1 - b
  let and_ab = a * b
  let or_ab = a + b - a * b
  let demorgan_and = 1 - and_ab == not_a + not_b - not_a * not_b
  let demorgan_or = 1 - or_ab == not_a * not_b
  let ok_not_a = not_a == 0 || not_a == 1
  let ok_and = and_ab == 0 || and_ab == 1
  let ok_or = or_ab == 0 || or_ab == 1
  ok_not_a && ok_and && ok_or && demorgan_and && demorgan_or
}

///|
/// AEAD ciphertext expansion adds exactly the authentication tag length.
pub fn law_aead_ciphertext_expansion(
  plain_len : Int32,
  tag_len : Int32,
) -> Int32 where {
  proof_require: plain_len >= 0 &&
  plain_len <= 1073741824 &&
  valid_tag_len(tag_len),
  proof_ensure: r => {
    r == plain_len + tag_len && r > plain_len && r - tag_len == plain_len
  },
} {
  plain_len + tag_len
}

///|
/// FIPS 203 ML-KEM parameter sizes are strictly consistent with module rank `k`.
pub fn law_mlkem_sizes_consistent(
  k : Int32,
) -> Bool where {
  proof_require: valid_mlkem_level(k),
  proof_ensure: r => r,
} {
  let ek = 384 * k + 32
  let dk = 768 * k + 96
  let ct = if k == 4 { 1568 } else { 320 * k + 128 }
  ek > 0 && dk > ek && ct > 0 && dk == 384 * k + ek + 64
}

///|
/// Shamir threshold scheme bounds: `2 <= t <= n <= 255` implies non-empty
/// share indices and strictly positive redundancy when `t < n`.
pub fn law_shamir_threshold_bounds(
  t : Int32,
  n : Int32,
) -> Bool where {
  proof_require: valid_shamir_params(t, n),
  proof_ensure: r => r,
} {
  let redundant = n - t
  t >= 2 && n <= 255 && redundant >= 0 && t + redundant == n
}
