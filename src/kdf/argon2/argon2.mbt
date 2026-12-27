// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
fn set_address_input(
  mem : FixedArray[UInt64],
  at : Int32,
  pass : Int32,
  lane : Int32,
  slice : Int32,
  blocks : Int32,
  passes : Int32,
  kind : Kind,
) -> Unit {
  let base = at * words_per_block
  for i in 0..<words_per_block {
    mem[base + i] = 0UL
  }
  mem[base] = pass.to_uint64()
  mem[base + 1] = lane.to_uint64()
  mem[base + 2] = slice.to_uint64()
  mem[base + 3] = blocks.to_uint64()
  mem[base + 4] = passes.to_uint64()
  mem[base + 5] = kind.code().to_uint64()
}

///|
/// Produce the next block of 128 addresses for the data-independent variants.
///
/// Two compressions against an all-zero block turn the counter block into
/// something with the avalanche properties of the permutation, which is where
/// the randomness that replaces "read the last block written" comes from.
fn next_addresses(
  mem : FixedArray[UInt64],
  zero_at : Int32,
  input_at : Int32,
  address_at : Int32,
  scratch : Scratch,
) -> Unit {
  let counter = input_at * words_per_block + 6
  mem[counter] = mem[counter] + 1UL
  compress(mem, zero_at, input_at, address_at, false, scratch)
  compress(mem, zero_at, address_at, address_at, false, scratch)
}

///|
/// The 64-byte initial hash H_0, RFC 9106 §3.2 step 1.
///
/// Every parameter goes in, including the lengths of the four variable-length
/// inputs, so a password that happens to equal a salt cannot produce the same
/// digest as a salt that equals a password. An absent secret or associated data
/// still contributes its length field — a zero — which is what keeps the
/// encoding unambiguous.
fn initial_digest(
  password : BytesView,
  salt : BytesView,
  secret : BytesView,
  ad : BytesView,
  kind : Kind,
  params : Params,
  len : Int32,
) -> Bytes {
  let h = @blake2.Hasher::new(kind=@blake2.Blake2b, len=64)
  h.write(le32(params.lanes))
  h.write(le32(len))
  h.write(le32(params.memory))
  h.write(le32(params.passes))
  h.write(le32(version))
  h.write(le32(kind.code()))
  let blobs : Array[BytesView] = [password, salt, secret, ad]
  for blob in blobs {
    h.write(le32(blob.length()))
    h.write(blob)
  }
  h.finish()
}

///|
/// Derive a key with Argon2.
///
/// `secret` is a pepper: a value kept outside the database, so that a stolen
/// table is useless without it. `ad` is associated data, which binds the output
/// to a context such as a user name. Both are optional and both change the
/// result, which is why the RFC gives them their own length fields.
///
/// `len` is the tag length; anything from 4 bytes up is allowed, and the default
/// matches what a password hash is normally stored as. `params` sets the cost,
/// and `kind` picks the variant — leave both alone unless you know why not.
///
/// ```moonbit nocheck
/// let tag = @argon2.key(
///   password,
///   salt,
///   kind=@argon2.Argon2id,
///   params=@argon2.interactive,
/// )
/// ```
pub fn key(
  password : BytesView,
  salt : BytesView,
  secret~ : BytesView = b"",
  ad~ : BytesView = b"",
  kind~ : Kind = Argon2id,
  params~ : Params = interactive,
  len~ : Int32 = 32,
) -> Bytes {
  guard len >= 4 else {
    abort("argon2: tag length must be at least 4 bytes, not \{len}")
  }
  let cost = Params::new(
    memory=params.memory,
    passes=params.passes,
    lanes=params.lanes,
  )
  let h0 = initial_digest(password, salt, secret, ad, kind, cost, len)
  // The memory has to be a whole number of blocks per lane, and each lane a
  // whole number of slices, so the requested size is rounded down here and the
  // rounding is part of what the initial hash above committed to.
  let blocks = 4 * cost.lanes * (cost.memory / (4 * cost.lanes))
  let column_count = blocks / cost.lanes
  let segment = column_count / sync_points
  // Three blocks past the matrix: an all-zero block, the counter block, and the
  // address block. Keeping them in the same array lets the compression function
  // serve all of them instead of needing a second code path over plain arrays.
  let zero_at = blocks
  let input_at = blocks + 1
  let address_at = blocks + 2
  let mem : FixedArray[UInt64] = FixedArray::make(
    (blocks + 3) * words_per_block,
    0UL,
  )
  let scratch : Scratch = {
    mixed: FixedArray::make(words_per_block, 0UL),
    held: FixedArray::make(words_per_block, 0UL),
  }
  for lane in 0..<cost.lanes {
    for column in 0..<2 {
      put_block(mem, lane * column_count + column, seed_block(h0, column, lane))
    }
  }
  for pass in 0..<cost.passes {
    for slice in 0..<sync_points {
      for lane in 0..<cost.lanes {
        let independent = match kind {
          Argon2i => true
          Argon2d => false
          Argon2id => pass == 0 && slice < 2
        }
        if independent {
          set_address_input(
            mem,
            input_at,
            pass,
            lane,
            slice,
            blocks,
            cost.passes,
            kind,
          )
        }
        // The first two blocks of the first slice are already seeded, so the
        // loop starts past them and the address counter has already been
        // consumed once by the time it does.
        let start = if pass == 0 && slice == 0 { 2 } else { 0 }
        if pass == 0 && slice == 0 && independent {
          next_addresses(mem, zero_at, input_at, address_at, scratch)
        }
        let mut current = slice * segment + start
        let mut previous = if current == 0 {
          column_count - 1
        } else {
          current - 1
        }
        for i in start..<segment {
          // The first block of a lane in a later pass follows the lane's last
          // block, which the arithmetic above already arranged; the second is
          // the only place the index has to be pulled back.
          if current == 1 {
            previous = 0
          }
          let pseudo = if independent {
            if i % 128 == 0 {
              next_addresses(mem, zero_at, input_at, address_at, scratch)
            }
            mem[address_at * words_per_block + i % 128]
          } else {
            mem[(lane * column_count + previous) * words_per_block]
          }
          // The high half picks the lane. In the first slice of the first pass
          // nothing else has been written that could be referenced, so the lane
          // is forced to our own.
          let reference_lane = if pass == 0 && slice == 0 {
            lane
          } else {
            ((pseudo >> 32) % cost.lanes.to_uint64()).to_int()
          }
          // How far back the reference may reach: everything already written in
          // this lane this pass, plus the whole of every other lane except the
          // slice currently in flight.
          let reach : Int32 = if pass == 0 {
            if slice == 0 {
              i - 1
            } else if reference_lane == lane {
              slice * segment + i - 1
            } else {
              slice * segment + (if i == 0 { -1 } else { 0 })
            }
          } else if reference_lane == lane {
            column_count - segment + i - 1
          } else {
            column_count - segment + (if i == 0 { -1 } else { 0 })
          }
          // Squaring J_1 and scaling by the reach is the non-uniform mapping of
          // §3.4.2: recent blocks are more likely to be referenced than old
          // ones, which is what keeps the memory from being sparse.
          let low = pseudo & 0xFFFF_FFFFUL
          let scaled = (reach.to_uint64() * ((low * low) >> 32)) >> 32
          let back = reach.to_uint64() - 1UL - scaled
          // After the first pass the reference may also come from the part of
          // this lane not yet overwritten, so the window rolls forward.
          let window : Int32 = if pass == 0 || slice == sync_points - 1 {
            0
          } else {
            (slice + 1) * segment
          }
          let width = column_count.to_uint64()
          let reference = ((window.to_uint64() + back) % width).to_int()
          compress(
            mem,
            lane * column_count + previous,
            reference_lane * column_count + reference,
            lane * column_count + current,
            pass != 0,
            scratch,
          )
          current = current + 1
          previous = previous + 1
        }
      }
    }
  }
  // The tag is H' of the XOR of the last column — every lane's final block
  // folded together, so that a lane cannot be computed in isolation.
  let acc : FixedArray[UInt64] = FixedArray::make(words_per_block, 0UL)
  for i in 0..<words_per_block {
    acc[i] = mem[(column_count - 1) * words_per_block + i]
  }
  for lane in 1..<cost.lanes {
    let base = (lane * column_count + column_count - 1) * words_per_block
    for i in 0..<words_per_block {
      acc[i] = acc[i] ^ mem[base + i]
    }
  }
  let tag = h_prime(words_to_bytes(acc), len)
  for i in 0..<mem.length() {
    mem[i] = 0UL
  }
  for i in 0..<acc.length() {
    acc[i] = 0UL
  }
  tag
}
