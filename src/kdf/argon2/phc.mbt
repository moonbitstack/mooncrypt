// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Three-layer `@moonknob` cost resolution (`Preset < Params < Flat`) and PHC
// string encoding / constant-time verification for Argon2 (RFC 9106).

///|
/// Resolve Argon2 cost parameters across three precedence layers:
/// `preset` (lowest) < `overrides` < explicit flat fields (highest).
pub fn resolve_params(
  preset~ : Params = interactive,
  overrides? : Params,
  memory? : Int32,
  passes? : Int32,
  lanes? : Int32,
) -> Params {
  let m = @moonknob.Merge::new(@moonknob.Wins::Extra)
  let base_mem = match overrides {
    Some(o) => m.pick("memory", preset.memory, Some(o.memory))
    None => preset.memory
  }
  let base_passes = match overrides {
    Some(o) => m.pick("passes", preset.passes, Some(o.passes))
    None => preset.passes
  }
  let base_lanes = match overrides {
    Some(o) => m.pick("lanes", preset.lanes, Some(o.lanes))
    None => preset.lanes
  }
  Params::new(
    memory=m.pick("memory", base_mem, memory),
    passes=m.pick("passes", base_passes, passes),
    lanes=m.pick("lanes", base_lanes, lanes),
  )
}

///|
fn parse_kind(name : String) -> Kind raise @spec.Broken {
  match name {
    "argon2id" => Argon2id
    "argon2i" => Argon2i
    "argon2d" => Argon2d
    _ => raise @spec.Broken::Weak
  }
}

///|
fn parse_i32(s : String) -> Int32 raise @spec.Broken {
  if s.length() == 0 {
    raise @spec.Broken::Weak
  }
  let mut acc = 0L
  for i in 0..<s.length() {
    let c = s[i].to_int()
    if c < 48 || c > 57 {
      raise @spec.Broken::Weak
    }
    acc = acc * 10L + (c - 48).to_int64()
    if acc > 0x7FFFFFFFL {
      raise @spec.Broken::Weak
    }
  }
  acc.to_int()
}

///|
fn b64_nopad_encode(data : BytesView) -> String {
  let s = @base64.encode(data)
  let out = StringBuilder()
  for i in 0..<s.length() {
    let ch = s[i]
    if ch != '=' {
      out.write_char(ch.unsafe_to_char())
    }
  }
  out.to_string()
}

///|
fn b64_nopad_decode(s : String) -> Bytes raise @spec.Broken {
  let buf = StringBuilder()
  buf.write_string(s)
  let rem = s.length() % 4
  if rem == 2 {
    buf.write_string("==")
  } else if rem == 3 {
    buf.write_string("=")
  } else if rem == 1 {
    raise @spec.Broken::Weak
  }
  @base64.decode(buf.to_string()) catch {
    _ => raise @spec.Broken::Weak
  }
}

///|
fn split_str(s : String, sep : Char) -> Array[String] {
  let out : Array[String] = []
  let mut start = 0
  for i in 0..<s.length() {
    if s[i].unsafe_to_char() == sep {
      out.push(s.unsafe_substring(start~, end=i))
      start = i + 1
    }
  }
  out.push(s.unsafe_substring(start~, end=s.length()))
  out
}

///|
/// Hash a password and encode the result in PHC string format:
/// `$argon2id$v=19$m=<mem>,t=<passes>,p=<lanes>$<salt_b64>$<hash_b64>`.
pub fn hash_phc(
  password : BytesView,
  salt : BytesView,
  params~ : Params = minimum,
  kind~ : Kind = Argon2id,
  len~ : Int32 = 32,
) -> String {
  let tag = key(password, salt, len~, kind~, params~)
  "$\{kind.name()}$v=\{version}$m=\{params.memory},t=\{params.passes},p=\{params.lanes}$\{b64_nopad_encode(salt)}$\{b64_nopad_encode(tag[:])}"
}

///|
/// Verify a password against a PHC-formatted Argon2 string in constant time.
pub fn verify_phc(password : BytesView, encoded : String) -> Bool {
  verify_phc_inner(password, encoded) catch {
    _ => false
  }
}

///|
fn verify_phc_inner(
  password : BytesView,
  encoded : String,
) -> Bool raise @spec.Broken {
  let parts = split_str(encoded, '$')
  if parts.length() != 6 || parts[0].length() != 0 {
    return false
  }
  let kind = parse_kind(parts[1])
  if parts[2] != "v=19" {
    return false
  }
  let kvs = split_str(parts[3], ',')
  if kvs.length() != 3 {
    return false
  }
  let mut mem = 0
  let mut passes = 0
  let mut lanes = 0
  for kv in kvs {
    if kv.has_prefix("m=") {
      mem = parse_i32(kv.unsafe_substring(start=2, end=kv.length()))
    } else if kv.has_prefix("t=") {
      passes = parse_i32(kv.unsafe_substring(start=2, end=kv.length()))
    } else if kv.has_prefix("p=") {
      lanes = parse_i32(kv.unsafe_substring(start=2, end=kv.length()))
    } else {
      return false
    }
  }
  if mem < 8 * lanes || passes < 1 || lanes < 1 {
    return false
  }
  let salt = b64_nopad_decode(parts[4])
  let want = b64_nopad_decode(parts[5])
  if want.length() < 4 {
    return false
  }
  let params = Params::new(memory=mem, passes~, lanes~)
  let got = key(password, salt[:], len=want.length(), kind~, params~)
  @spec.eq(got[:], want[:])
}
