// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Strict DER reader (X.690) with 64-bit length overflow guards and nesting
// depth enforcement.

///|
/// A refused encoding. `Malformed` is a hostile or corrupt certificate;
/// `Unsupported` is well-formed DER this parser deliberately does not read.
#derive(Eq)
pub(all) suberror Refused {
  Malformed(String)
  Unsupported(String)
}

///|
/// DER errors print as the fault they are, so a rejected certificate names its
/// own reason.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
    Unsupported(m) => logger.write_string("Unsupported(" + m + ")")
  }
}

///|
/// One decoded element: the tag byte, the contents, and `raw` — tag, length and
/// contents together.
pub(all) struct Tlv {
  tag : Int32
  value : BytesView
  raw : BytesView
}

///|
/// A decoded BIT STRING: the content bytes and how many low bits of the last
/// byte are padding.
#derive(Eq, Debug)
pub(all) struct Bits {
  bytes : Bytes
  unused : Int32
}

///|
/// Whether bit `i` is set, counting from the most significant bit of the first
/// byte — the numbering X.509 uses for keyUsage.
pub fn Bits::get(self : Bits, i : Int32) -> Bool {
  if i < 0 || i >= self.bytes.length() * 8 - self.unused {
    return false
  }
  (self.bytes[i / 8].to_int() & (0x80 >> (i % 8))) != 0
}

///|
/// Read the element at the head of `input`.
pub fn read(input : BytesView) -> Tlv raise Refused {
  if input.length() < 2 {
    raise Malformed("truncated header")
  }
  let tag = input[0].to_int()
  if (tag & 0x1f) == 0x1f {
    raise Unsupported("multi-byte tag")
  }
  let first = input[1].to_int()
  let mut off = 2
  let mut len = 0L
  if first >= 0x80 {
    let octets = first & 0x7f
    if octets == 0 {
      raise Malformed("indefinite length")
    }
    if octets > 4 {
      raise Malformed("length over four octets")
    }
    if input.length() < 2 + octets {
      raise Malformed("truncated length")
    }
    if input[2] == b'\x00' {
      raise Malformed("non-minimal length")
    }
    for i in 0..<octets {
      len = len * 256L + input[2 + i].to_int64()
    }
    if len < 128L {
      raise Malformed("non-minimal length")
    }
    off = 2 + octets
  } else {
    len = first.to_int64()
  }
  if len > (input.length() - off).to_int64() {
    raise Malformed("length exceeds input")
  }
  let end = off + len.to_int()
  { tag, value: input[off:end], raw: input[0:end], }
}

///|
/// Read the one element that is the whole of `input`. Bytes after it are an
/// error.
pub fn only(input : BytesView) -> Tlv raise Refused {
  let t = read(input)
  if t.raw.length() != input.length() {
    raise Malformed("trailing bytes")
  }
  t
}

///|
/// Recursively validate DER structure and enforce a maximum nesting depth.
pub fn validate_depth(
  input : BytesView,
  max_depth~ : Int32 = 32,
) -> Tlv raise Refused {
  let root = only(input)
  check_depth(root, max_depth)
  root
}

///|
fn check_depth(t : Tlv, remaining : Int32) -> Unit raise Refused {
  if remaining < 0 {
    raise Malformed("nesting depth exceeded")
  }
  if (t.tag & 0x20) != 0 {
    let children = t.items()
    for c in children {
      check_depth(c, remaining - 1)
    }
  }
}

///|
/// Whether `tag` is the context-specific `[n]` of an IMPLICIT or EXPLICIT
/// field.
pub fn context(tag : Int32, n : Int32) -> Bool {
  (tag & 0xc0) == 0x80 && (tag & 0x1f) == n
}

///|
/// The elements a constructed value holds, in encoding order.
pub fn Tlv::items(self : Tlv) -> Array[Tlv] raise Refused {
  if (self.tag & 0x20) == 0 {
    raise Malformed("primitive value has no elements")
  }
  let out = []
  let mut rest = self.value
  while rest.length() > 0 {
    let t = read(rest)
    out.push(t)
    rest = rest[t.raw.length():]
  }
  out
}

///|
/// A BOOLEAN. DER admits only 0x00 and 0xFF, so any other octet is refused.
pub fn Tlv::bool(self : Tlv) -> Bool raise Refused {
  if self.tag != 0x01 {
    raise Malformed("not a BOOLEAN")
  }
  if self.value.length() != 1 {
    raise Malformed("BOOLEAN is not one octet")
  }
  match self.value[0] {
    b'\x00' => false
    b'\xff' => true
    _ => raise Malformed("non-DER BOOLEAN octet")
  }
}

///|
/// An INTEGER, two's complement as X.690 §8.3 defines it.
pub fn Tlv::int(self : Tlv) -> BigInt raise Refused {
  if self.tag != 0x02 {
    raise Malformed("not an INTEGER")
  }
  let v = self.value
  if v.length() == 0 {
    raise Malformed("empty INTEGER")
  }
  if v.length() > 1 {
    let redundant_zero = v[0] == b'\x00' && (v[1].to_int() & 0x80) == 0
    let redundant_ones = v[0] == b'\xff' && (v[1].to_int() & 0x80) != 0
    if redundant_zero || redundant_ones {
      raise Malformed("non-minimal INTEGER")
    }
  }
  let m = BigInt::from_octets(v)
  if (v[0].to_int() & 0x80) != 0 {
    m - ((1 : BigInt) << (8 * v.length()))
  } else {
    m
  }
}

///|
/// An OCTET STRING's contents.
pub fn Tlv::octets(self : Tlv) -> BytesView raise Refused {
  if self.tag != 0x04 {
    raise Malformed("not an OCTET STRING")
  }
  self.value
}

///|
/// A BIT STRING.
pub fn Tlv::bits(self : Tlv) -> Bits raise Refused {
  if self.tag != 0x03 {
    raise Malformed("not a BIT STRING")
  }
  if self.value.length() == 0 {
    raise Malformed("BIT STRING without its unused-bit count")
  }
  let unused = self.value[0].to_int()
  if unused > 7 || (unused > 0 && self.value.length() == 1) {
    raise Malformed("bad unused-bit count")
  }
  { bytes: self.value[1:].to_owned(), unused, }
}

///|
/// An OBJECT IDENTIFIER in dotted-decimal form.
pub fn Tlv::oid(self : Tlv) -> String raise Refused {
  if self.tag != 0x06 {
    raise Malformed("not an OBJECT IDENTIFIER")
  }
  let v = self.value
  if v.length() == 0 {
    raise Malformed("empty OBJECT IDENTIFIER")
  }
  if (v[v.length() - 1].to_int() & 0x80) != 0 {
    raise Malformed("OID ends mid-arc")
  }
  let arcs : Array[Int64] = []
  let mut acc = 0L
  let mut fresh = true
  for i in 0..<v.length() {
    let b = v[i].to_int()
    if fresh && b == 0x80 {
      raise Malformed("non-minimal OID arc")
    }
    if acc > 0x1ffffffL {
      raise Unsupported("OID arc over 32 bits")
    }
    acc = acc * 128L + (b & 0x7f).to_int64()
    fresh = false
    if (b & 0x80) == 0 {
      arcs.push(acc)
      acc = 0L
      fresh = true
    }
  }
  let head = arcs[0]
  let first = if head < 40L { 0L } else if head < 80L { 1L } else { 2L }
  let out = StringBuilder::StringBuilder()
  out.write_string(first.to_string())
  out.write_string(".")
  out.write_string((head - first * 40L).to_string())
  for i in 1..<arcs.length() {
    out.write_string(".")
    out.write_string(arcs[i].to_string())
  }
  out.to_string()
}

///|
/// Octets of one of the ASCII string types as text.
pub fn ascii(v : BytesView) -> String raise Refused {
  for i in 0..<v.length() {
    if v[i].to_int() >= 0x80 {
      raise Malformed("non-ASCII octet in an ASCII string type")
    }
  }
  @utf8.decode_lossy(v)
}

///|
/// A DirectoryString or IA5String as text.
pub fn Tlv::text(self : Tlv) -> String raise Refused {
  let v = self.value
  match self.tag {
    0x0c => @utf8.decode_lossy(v)
    0x13 | 0x16 | 0x12 | 0x1a => ascii(v)
    0x14 => {
      let chars = []
      for i in 0..<v.length() {
        chars.push(v[i].to_int().unsafe_to_char())
      }
      String::from_array(chars[:])
    }
    0x1e => {
      if v.length() % 2 != 0 {
        raise Malformed("odd-length BMPString")
      }
      let chars = []
      for i = 0; i < v.length(); i = i + 2 {
        let unit = (v[i].to_int() << 8) | v[i + 1].to_int()
        if unit >= 0xd800 && unit <= 0xdfff {
          raise Malformed("surrogate in BMPString")
        }
        chars.push(unit.unsafe_to_char())
      }
      String::from_array(chars[:])
    }
    0x1c => raise Unsupported("UniversalString")
    _ => raise Malformed("not a string type")
  }
}

///|
fn digits(v : BytesView, off : Int32, n : Int32) -> Int32 raise Refused {
  let mut acc = 0
  for i in 0..<n {
    let c = v[off + i].to_int()
    if c < 0x30 || c > 0x39 {
      raise Malformed("non-digit in a time")
    }
    acc = acc * 10 + (c - 0x30)
  }
  acc
}

///|
/// A UTCTime or GeneralizedTime as seconds since the Unix epoch.
pub fn Tlv::time(self : Tlv) -> Int64 raise Refused {
  let v = self.value
  let (year, off) = match self.tag {
    0x17 => {
      if v.length() != 13 {
        raise Malformed("UTCTime is not YYMMDDHHMMSSZ")
      }
      let yy = digits(v, 0, 2)
      (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2)
    }
    0x18 => {
      if v.length() != 15 {
        raise Malformed("GeneralizedTime is not YYYYMMDDHHMMSSZ")
      }
      (digits(v, 0, 4), 4)
    }
    _ => raise Malformed("not a time")
  }
  if v[v.length() - 1] != b'Z' {
    raise Malformed("time is not UTC")
  }
  let month = digits(v, off, 2)
  let day = digits(v, off + 2, 2)
  let hour = digits(v, off + 4, 2)
  let minute = digits(v, off + 6, 2)
  let second = digits(v, off + 8, 2)
  let date = @moondate.Date::new(year, month, day) catch {
    _ => raise Malformed("time out of range")
  }
  let _ = @moondate.Time::new(hour, minute, second~) catch {
    _ => raise Malformed("time out of range")
  }
  if second > 59 {
    raise Malformed("time out of range")
  }
  date.days().to_int64() * 86400L +
  (hour * 3600 + minute * 60 + second).to_int64()
}

///|
pub extend Bits with Debug::{to_repr}

///|
pub extend Bits with Eq::{not_equal, equal}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
pub extend Refused with Show::{to_string, output}
