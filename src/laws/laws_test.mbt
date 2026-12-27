///|
test "mooncrypt formal laws" {
  assert_eq(@laws.clamp_tag_len(1), 4)
  assert_eq(@laws.clamp_tag_len(32), 16)
  assert_eq(@laws.clamp_tag_len(12), 12)
  assert_eq(@laws.remaining_cipher_budget(16, 64), 48)
  assert_true(@laws.valid_key_bits(256))
  assert_true(@laws.law_ct_choice_boolean_algebra(0, 1))
  assert_true(@laws.law_ct_choice_boolean_algebra(1, 1))
  assert_eq(@laws.law_aead_ciphertext_expansion(100, 16), 116)
  assert_true(@laws.law_mlkem_sizes_consistent(2))
  assert_true(@laws.law_mlkem_sizes_consistent(3))
  assert_true(@laws.law_mlkem_sizes_consistent(4))
  assert_true(@laws.law_shamir_threshold_bounds(3, 5))
}
