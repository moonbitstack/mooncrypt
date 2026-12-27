// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// An opaque mutable buffer for key material that supports explicit zeroization
/// and constant-time equality.
struct SecretBytes {
  buf : FixedArray[Byte]
}

///|
/// Allocate a zero-initialized `SecretBytes` of `len` bytes.
pub fn SecretBytes::zeros(len : Int32) -> SecretBytes {
  { buf: FixedArray::make(len, b'\x00'), }
}

///|
/// Copy `data` into a new `SecretBytes` buffer.
pub fn SecretBytes::from_bytes(data : BytesView) -> SecretBytes {
  let buf = FixedArray::make(data.length(), b'\x00')
  for i in 0..<data.length() {
    buf[i] = data[i]
  }
  { buf, }
}

///|
/// Wrap an existing `FixedArray[Byte]` without copying.
/// Callers should not retain external references after passing ownership here.
pub fn SecretBytes::wrap(buf : FixedArray[Byte]) -> SecretBytes {
  { buf, }
}

///|
/// Length of the secret buffer in bytes.
pub fn SecretBytes::length(self : SecretBytes) -> Int32 {
  self.buf.length()
}

///|
/// Overwrite every byte in the buffer with zero.
pub fn SecretBytes::wipe(self : SecretBytes) -> Unit {
  wipe(self.buf)
}

///|
/// Borrow the underlying mutable buffer for a scoped operation.
pub fn SecretBytes::as_fixed(self : SecretBytes) -> FixedArray[Byte] {
  self.buf
}

///|
/// Copy the secret bytes out as an immutable `Bytes`.
pub fn SecretBytes::to_bytes(self : SecretBytes) -> Bytes {
  Bytes::from_array(self.buf[:])
}

///|
/// View the secret bytes without allocating.
pub fn SecretBytes::to_view(self : SecretBytes) -> BytesView {
  Bytes::from_array(self.buf[:])[:]
}

///|
/// Compare two secret buffers in constant time.
pub fn SecretBytes::ct_eq(self : SecretBytes, other : SecretBytes) -> Choice {
  ct_eq(self.to_view(), other.to_view())
}

///|
/// Check whether every byte in the secret buffer is currently zero in constant
/// time.
pub fn SecretBytes::is_zeroed(self : SecretBytes) -> Bool {
  let mut acc = 0U
  for i in 0..<self.buf.length() {
    acc = acc | self.buf[i].to_uint()
  }
  acc == 0U
}

///|
/// Run `body` with `secret`, guaranteeing `secret.wipe()` runs on exit —
/// including when `body` raises an error.
pub fn[T, E : Error] with_secret(
  secret : SecretBytes,
  body : (SecretBytes) -> T raise E,
) -> T raise E {
  defer secret.wipe()
  body(secret)
}
