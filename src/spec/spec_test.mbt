// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "subtle Choice boolean algebra and selection" {
  let f = @spec.Choice::false_()
  let t = @spec.Choice::true_()
  assert_eq(f.to_bool(), false)
  assert_eq(t.to_bool(), true)
  assert_eq(@spec.Choice::from_u8(0).to_bool(), false)
  assert_eq(@spec.Choice::from_u8(1).to_bool(), true)
  assert_eq(@spec.Choice::from_u8(42).to_bool(), true)
  assert_eq(@spec.Choice::from_u8(255).to_bool(), true)
  assert_eq(t.bit_and(t).to_bool(), true)
  assert_eq(t.bit_and(f).to_bool(), false)
  assert_eq(f.bit_or(t).to_bool(), true)
  assert_eq(f.bit_or(f).to_bool(), false)
  assert_eq(t.bit_xor(t).to_bool(), false)
  assert_eq(t.bit_xor(f).to_bool(), true)
  assert_eq(f.bit_not().to_bool(), true)
  assert_eq(t.bit_not().to_bool(), false)
  assert_eq(@spec.ct_select(f, b'\x11', b'\x22'), b'\x11')
  assert_eq(@spec.ct_select(t, b'\x11', b'\x22'), b'\x22')
  assert_eq(@spec.ct_select_u32(f, 0x11223344U, 0xAABBCCDDU), 0x11223344U)
  assert_eq(@spec.ct_select_u32(t, 0x11223344U, 0xAABBCCDDU), 0xAABBCCDDU)
  assert_eq(@spec.ct_select_u64(f, 1UL, 2UL), 1UL)
  assert_eq(@spec.ct_select_u64(t, 1UL, 2UL), 2UL)
  assert_eq(@spec.ct_eq_u32(7U, 7U).to_bool(), true)
  assert_eq(@spec.ct_eq_u32(7U, 8U).to_bool(), false)
  assert_eq(@spec.ct_eq_u64(9UL, 9UL).to_bool(), true)
  assert_eq(@spec.ct_eq_u64(9UL, 10UL).to_bool(), false)
  assert_eq(@spec.ct_lt_u32(3U, 5U).to_bool(), true)
  assert_eq(@spec.ct_lt_u32(5U, 5U).to_bool(), false)
  assert_eq(@spec.ct_lt_u32(6U, 5U).to_bool(), false)
  assert_eq(@spec.ct_lt_u64(3UL, 5UL).to_bool(), true)
  assert_eq(@spec.ct_lt_u64(5UL, 5UL).to_bool(), false)
  assert_eq(@spec.ct_lt_u64(0xFFFF_FFFF_FFFF_FFFFUL, 0UL).to_bool(), false)
  assert_eq(@spec.ct_lt_u64(0UL, 0xFFFF_FFFF_FFFF_FFFFUL).to_bool(), true)
}

///|
test "subtle ct_eq and ct_cmov" {
  let a = b"mooncrypt"[:]
  let b = b"mooncrypt"[:]
  let c = b"mooncrzpt"[:]
  let d = b"short"[:]
  assert_eq(@spec.ct_eq(a, b).to_bool(), true)
  assert_eq(@spec.ct_eq(a, c).to_bool(), false)
  assert_eq(@spec.ct_eq(a, d).to_bool(), false)
  let dst : FixedArray[Byte] = [1, 2, 3, 4]
  let src = b"\x0A\x0B\x0C\x0D"[:]
  @spec.ct_cmov(@spec.Choice::false_(), dst, src)
  assert_eq(Bytes::from_array(dst[:]), b"\x01\x02\x03\x04")
  @spec.ct_cmov(@spec.Choice::true_(), dst, src)
  assert_eq(Bytes::from_array(dst[:]), b"\x0A\x0B\x0C\x0D")
}

///|
test "SecretBytes wipes on normal return and on raise" {
  let s1 = @spec.SecretBytes::from_bytes(b"supersecret"[:])
  assert_eq(s1.is_zeroed(), false)
  let n = @spec.with_secret(s1, s => {
    assert_eq(s.length(), 11)
    s.length()
  }) catch {
    _ => -1
  }
  assert_eq(n, 11)
  assert_eq(s1.is_zeroed(), true)

  let s2 = @spec.SecretBytes::from_bytes(b"topsecret!!"[:])
  let mut caught = false
  try {
    let _ : Unit = @spec.with_secret(s2, _ => raise @spec.Broken::Tag)
  } catch {
    @spec.Broken::Tag => caught = true
    _ => ()
  }
  assert_eq(caught, true)
  assert_eq(s2.is_zeroed(), true)
}
