///|
test "mooncrypt formal laws" {
  assert_eq(@laws.clamp_tag_len(1), 4)
  assert_eq(@laws.clamp_tag_len(32), 16)
  assert_eq(@laws.clamp_tag_len(12), 12)
  assert_eq(@laws.remaining_cipher_budget(16, 64), 48)
  assert_true(@laws.valid_key_bits(256))
}
