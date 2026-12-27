// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// A 1024-byte block is 128 words, and everything below counts in those.
let words_per_block : Int32 = 128

///|
/// A pass over the memory is cut into four slices so that lanes can be filled
/// in parallel without ever looking at a block another lane has not written
/// yet. The number is part of the design, not a tunable.
let sync_points : Int32 = 4

///|
/// RFC 9106 §3.2: each lane needs at least two blocks per slice, so eight.
let min_memory_per_lane : Int32 = 8

///|
/// The version byte that goes into the initial hash. Version 0x13 — 19 — is
/// the only one RFC 9106 describes, and the only one where a block in a second
/// pass is mixed into the existing block instead of replacing it.
let version : Int32 = 19

///|
/// Which of the three functions to run. They differ only in where the index of
/// the reference block comes from.
#derive(Eq, Debug)
pub(all) enum Kind {
  ///
  /// Addresses are read out of the last block written. Fastest, and the only
  /// choice that is safe against a GPU attacker only if the machine is not
  /// shared: the address sequence is a function of the password.
  Argon2d
  ///
  /// Addresses are generated from a counter, so the sequence depends on the
  /// lane and the pass number rather than on the data. Immune to cache-timing
  /// side channels, at the cost of two passes' worth of address computation.
  Argon2i
  ///
  /// Pass number zero, slices zero and one, are data-independent; everything
  /// after that is data-dependent. RFC 9106 §4 recommends this as the default
  /// because it costs almost nothing and closes the cheap attacks.
  Argon2id
}

///|
pub extend Kind with Eq::{equal, not_equal}

///|
pub extend Kind with Debug::{to_repr}

///|
/// The number the function is identified by inside the initial hash.
pub fn Kind::code(self : Kind) -> Int32 {
  match self {
    Argon2d => 0
    Argon2i => 1
    Argon2id => 2
  }
}

///|
/// The spelling the RFC uses, for error messages and parameter records.
pub fn Kind::name(self : Kind) -> String {
  match self {
    Argon2d => "Argon2d"
    Argon2i => "Argon2i"
    Argon2id => "Argon2id"
  }
}

///|
/// The three numbers a derivation is defined by.
///
/// `memory` is in kibibytes, and it is what the function is really about: the
/// derivation allocates that much and reads it back in a password-dependent
/// order, so an attacker who cannot afford the memory cannot compute the hash
/// cheaply at all. `passes` multiplies the time without changing the memory.
/// `lanes` is how many independent chains are kept; it is the only knob that
/// helps when the work runs on a GPU, and each lane needs eight blocks.
///
/// The tag length is not here: it is an argument to the derivation, because two
/// calls that differ only in how long an output they want are still the same
/// function with the same cost.
#derive(Eq, Debug)
pub(all) struct Params {
  memory : Int32
  passes : Int32
  lanes : Int32
}

///|
pub extend Params with Eq::{equal, not_equal}

///|
pub extend Params with Debug::{to_repr}

///|
/// The first option RFC 9106 §4 recommends: 2 GiB, one pass, four lanes. Big
/// enough that a dedicated attacker has to buy the memory, and one pass keeps
/// the wall-clock time at a single sweep.
pub let recommended : Params = { memory: 2097152, passes: 1, lanes: 4, }

///|
/// The second option: 64 MiB, three passes, four lanes. A tenth of the memory
/// and about the same time, for the case where 2 GiB per login is not
/// affordable.
pub let interactive : Params = { memory: 65536, passes: 3, lanes: 4, }

///|
/// The smallest derivation that is still Argon2: 8 KiB, one pass, one lane. It
/// exists so that tests and protocol fixtures can name a size rather than
/// invent one, and it is not a safe way to store a password.
pub let minimum : Params = { memory: 8, passes: 1, lanes: 1, }

///|
/// Check the three numbers before a derivation allocates anything.
///
/// `memory` has to leave room for eight blocks per lane, which is the point
/// below which the reference block rule in §3.4.1 stops working; `lanes` has to
/// be at least one and small enough that the lane number fits in the address
/// computation; and `passes` has to be at least one, since zero passes would
/// leave the memory untouched.
pub fn Params::new(
  memory~ : Int32 = 65536,
  passes~ : Int32 = 3,
  lanes~ : Int32 = 4,
) -> Params {
  guard lanes >= 1 else {
    abort("argon2: lanes must be at least 1, not \{lanes}")
  }
  guard passes >= 1 else {
    abort("argon2: passes must be at least 1, not \{passes}")
  }
  guard memory >= min_memory_per_lane * lanes else {
    abort(
      "argon2: memory must be at least \{min_memory_per_lane * lanes} KiB for \{lanes} lanes, not \{memory}",
    )
  }
  { memory, passes, lanes, }
}

///|
/// How many bytes a derivation with these parameters will actually allocate:
/// the memory is rounded down to a whole number of blocks per slice, and each
/// block is 1 KiB.
pub fn Params::memory_bytes(self : Params) -> Int32 {
  let cost = Params::new(
    memory=self.memory,
    passes=self.passes,
    lanes=self.lanes,
  )
  4 * cost.lanes * (cost.memory / (4 * cost.lanes)) * 1024
}

///|
/// A little-endian 32-bit field, which is how every length and constant in the
/// initial hash is written.
fn le32(x : Int32) -> Bytes {
  let v = x.to_uint64()
  Bytes::from_array([
    (v & 0xFFUL).to_byte(),
    ((v >> 8) & 0xFFUL).to_byte(),
    ((v >> 16) & 0xFFUL).to_byte(),
    ((v >> 24) & 0xFFUL).to_byte(),
  ])
}

///|
/// Concatenate any number of byte strings, which the initial hash needs in
/// order and the test vectors are easier to read with.
fn concat(parts : Array[BytesView]) -> Bytes {
  let out : Array[Byte] = []
  for part in parts {
    for i in 0..<part.length() {
      out.push(part[i])
    }
  }
  Bytes::from_array(out)
}

///|
/// `LE32(len) || input` — the first thing H' does to its argument.
fn with_length_prefix(len : Int32, input : BytesView) -> Bytes {
  concat([le32(len), input])
}

///|
/// The variable-length hash H', RFC 9106 §3.3.
///
/// BLAKE2b is only defined for outputs up to 64 bytes, but Argon2 needs 1024
/// whenever it seeds a block, so the short case is BLAKE2b itself and the long
/// case is a chain: each round hashes the previous 64-byte digest and appends
/// its first 32 bytes, and the last round widens to whatever is still missing.
/// Every block seed and the final tag go through here, so its exact shape is
/// part of the standard rather than an implementation choice.
fn h_prime(input : BytesView, len : Int32) -> Bytes {
  let seed = with_length_prefix(len, input)
  if len <= 64 {
    return @blake2.hash(seed, kind=@blake2.Blake2b, len~)
  }
  // Two 64-byte digests are consumed per 64 bytes of output, so the number of
  // full-length rounds is `ceil(len / 32) - 2` and the remainder is what the
  // final, shorter hash has to cover.
  let rounds = (len + 31) / 32 - 2
  let out : Array[Byte] = []
  let mut v = @blake2.hash(seed, kind=@blake2.Blake2b, len=64)
  for round in 0..<rounds {
    if round > 0 {
      v = @blake2.hash(v, kind=@blake2.Blake2b, len=64)
    }
    for i in 0..<32 {
      out.push(v[i])
    }
  }
  let tail = @blake2.hash(v, kind=@blake2.Blake2b, len=len - 32 * rounds)
  for i in 0..<tail.length() {
    out.push(tail[i])
  }
  Bytes::from_array(out)
}

///|
/// The 1024-byte block that seeds one lane of the memory, RFC 9106 §3.2 steps 3
/// and 4: `H'(H_0 || LE32(column) || LE32(lane), 1024)`.
fn seed_block(h0 : BytesView, column : Int32, lane : Int32) -> Bytes {
  h_prime(concat([h0, le32(column), le32(lane)]), 1024)
}

///|
/// The two scratch blocks the compression function needs, allocated once.
///
/// They are passed in rather than made per block because a real derivation
/// calls the compression function hundreds of thousands of times, and two
/// allocations of a kilobyte each would cost more than the arithmetic does.
priv struct Scratch {
  ///
  /// `X XOR Y`, then the permutation applied to it in place.
  mixed : FixedArray[UInt64]
  ///
  /// `X XOR Y` — or `X XOR Y XOR old` — held back so the result can be folded
  /// into it once the permutation has run.
  held : FixedArray[UInt64]
}

///|
/// `a + b + 2 * low32(a) * low32(b)`, the multiplication that makes Argon2's
/// permutation BLAKE2's rather than a plain ARX round.
