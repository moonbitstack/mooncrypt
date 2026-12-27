// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9497 Oblivious Pseudorandom Functions (`OPRF`, `VOPRF`, `POPRF`)
// instantiated over `ristretto255-SHA512`.

///|
let context_prefix : Bytes = b"OPRFV1-"

///|
let suite_id : Bytes = b"ristretto255-SHA512"

///|
fn i2osp2(n : Int32) -> Bytes {
  Bytes::from_array([((n >> 8) & 0xFF).to_byte(), (n & 0xFF).to_byte()])
}

///|
fn concat(parts : Array[BytesView]) -> Bytes {
  let buf = Buffer()
  for p in parts {
    buf.write_bytesview(p)
  }
  buf.to_bytes()
}

///|
fn context_string(mode : Byte) -> Bytes {
  concat([context_prefix[:], Bytes::from_array([mode])[:], b"-"[:], suite_id[:]])
}

///|
/// RFC 9380 `expand_message_xmd` with SHA-512 (b_in_bytes = 64, r_in_bytes = 128).
fn expand_message_xmd(
  msg : BytesView,
  dst : BytesView,
  len_in_bytes : Int32,
) -> Bytes {
  let b = 64
  let r = 128
  let ell = (len_in_bytes + b - 1) / b
  let dst_prime = concat([dst, Bytes::from_array([dst.length().to_byte()])[:]])
  let z_pad = Bytes::make(r, b'\x00')
  let l_i_b_str = i2osp2(len_in_bytes)
  let msg_prime = concat([z_pad[:], msg, l_i_b_str[:], b"\x00"[:], dst_prime[:]])
  let b0 = @sha2.hash(msg_prime[:], kind=@sha2.Sha512)
  let b1 = @sha2.hash(
    concat([b0[:], b"\x01"[:], dst_prime[:]])[:],
    kind=@sha2.Sha512,
  )
  let out = Buffer(capacity=len_in_bytes)
  out.write_bytesview(b1[:])
  let mut prev = b1
  for i in 2..<=ell {
    let xored : FixedArray[Byte] = FixedArray::make(b, b'\x00')
    for j in 0..<b {
      xored[j] = b0[j] ^ prev[j]
    }
    let bi = @sha2.hash(
      concat([
        Bytes::from_array(xored[:])[:],
        Bytes::from_array([i.to_byte()])[:],
        dst_prime[:],
      ])[:],
      kind=@sha2.Sha512,
    )
    out.write_bytesview(bi[:])
    prev = bi
  }
  out.to_bytes()[0:len_in_bytes].to_owned()
}

///|
fn hash_to_group(
  mode : Byte,
  input : BytesView,
  dst_prefix : BytesView,
) -> @ristretto.RistrettoPoint {
  let dst = concat([dst_prefix, context_string(mode)[:]])
  let uniform = expand_message_xmd(input, dst[:], 64)
  @ristretto.RistrettoPoint::from_uniform_bytes(uniform[:]) catch {
    _ => abort("oprf: hash_to_group failed")
  }
}

///|
fn hash_to_scalar(
  mode : Byte,
  input : BytesView,
  dst_prefix : BytesView,
) -> @ristretto.RistrettoScalar {
  let dst = concat([dst_prefix, context_string(mode)[:]])
  let uniform = expand_message_xmd(input, dst[:], 64)
  @ristretto.RistrettoScalar::from_bytes_wide(uniform[:])
}

///|
fn finalize_hash(
  input : BytesView,
  unblinded : BytesView,
  info : BytesView?,
) -> Bytes {
  let base = match info {
    None =>
      concat([
        i2osp2(input.length())[:],
        input,
        i2osp2(unblinded.length())[:],
        unblinded,
        b"Finalize"[:],
      ])
    Some(inf) =>
      concat([
        i2osp2(input.length())[:],
        input,
        i2osp2(inf.length())[:],
        inf,
        i2osp2(unblinded.length())[:],
        unblinded,
        b"Finalize"[:],
      ])
  }
  @sha2.hash(base[:], kind=@sha2.Sha512)
}

///|
/// A blinded OPRF/VOPRF/POPRF evaluation request state held by the client.
pub struct BlindState {
  blind : @ristretto.RistrettoScalar
  blinded : @ristretto.RistrettoPoint
}

///|
/// Blind `input` using a caller-supplied non-zero scalar `r`.
pub fn blind_with(
  mode : Byte,
  input : BytesView,
  r : @ristretto.RistrettoScalar,
) -> BlindState {
  let pt = hash_to_group(mode, input, b"HashToGroup-"[:])
  { blind: r, blinded: pt.mul(r), }
}

///|
/// Blinded point encoding (32 bytes).
pub fn BlindState::encode(self : BlindState) -> Bytes {
  self.blinded.encode()
}

///|
/// OPRF server (`mode = 0x00`).
pub struct OprfServer {
  sk : @ristretto.RistrettoScalar
}

///|
pub fn OprfServer::new(sk : @ristretto.RistrettoScalar) -> OprfServer {
  { sk, }
}

///|
pub fn OprfServer::blind_evaluate(
  self : OprfServer,
  blinded_bytes : BytesView,
) -> Bytes raise @spec.Broken {
  let b = @ristretto.RistrettoPoint::decode(blinded_bytes)
  b.mul(self.sk).encode()
}

///|
/// OPRF client (`mode = 0x00`).
pub(all) struct OprfClient {}

///|
pub fn OprfClient::finalize(
  input : BytesView,
  state : BlindState,
  evaluated_bytes : BytesView,
) -> Bytes raise @spec.Broken {
  let ev = @ristretto.RistrettoPoint::decode(evaluated_bytes)
  let unblinded = ev.mul(state.blind.inv()).encode()
  finalize_hash(input, unblinded[:], None)
}

///|
/// Schnorr-style DLEQ proof of discrete-log equality (`log_G(pk) == log_B(E)`).
pub(all) struct DleqProof {
  c : @ristretto.RistrettoScalar
  s : @ristretto.RistrettoScalar
}

///|
fn dleq_challenge(
  mode : Byte,
  a_pt : @ristretto.RistrettoPoint,
  b_pt : @ristretto.RistrettoPoint,
  c_pt : @ristretto.RistrettoPoint,
  d_pt : @ristretto.RistrettoPoint,
  e_pt : @ristretto.RistrettoPoint,
) -> @ristretto.RistrettoScalar {
  let bm = concat([
    i2osp2(32)[:],
    a_pt.encode()[:],
    i2osp2(32)[:],
    b_pt.encode()[:],
    i2osp2(32)[:],
    c_pt.encode()[:],
    i2osp2(32)[:],
    d_pt.encode()[:],
    i2osp2(32)[:],
    e_pt.encode()[:],
    b"Challenge"[:],
  ])
  hash_to_scalar(mode, bm[:], b"HashToScalar-"[:])
}

///|
/// Generate a DLEQ proof with deterministic nonce `k`.
pub fn dleq_prove(
  mode : Byte,
  sk : @ristretto.RistrettoScalar,
  pk : @ristretto.RistrettoPoint,
  blinded : @ristretto.RistrettoPoint,
  evaluated : @ristretto.RistrettoPoint,
  k : @ristretto.RistrettoScalar,
) -> DleqProof {
  let g = @ristretto.RistrettoPoint::generator()
  let t2 = g.mul(k)
  let t3 = blinded.mul(k)
  let c = dleq_challenge(mode, pk, blinded, evaluated, t2, t3)
  let s = k.sub(c.mul(sk))
  { c, s, }
}

///|
/// Verify a DLEQ proof that `(pk, blinded, evaluated)` share a discrete log.
pub fn dleq_verify(
  mode : Byte,
  pk : @ristretto.RistrettoPoint,
  blinded : @ristretto.RistrettoPoint,
  evaluated : @ristretto.RistrettoPoint,
  proof : DleqProof,
) -> Bool {
  let g = @ristretto.RistrettoPoint::generator()
  let t2 = g.mul(proof.s).add(pk.mul(proof.c))
  let t3 = blinded.mul(proof.s).add(evaluated.mul(proof.c))
  let expected = dleq_challenge(mode, pk, blinded, evaluated, t2, t3)
  expected.equal(proof.c)
}

///|
/// VOPRF server (`mode = 0x01`) with verifiable DLEQ proof.
pub struct VoprfServer {
  sk : @ristretto.RistrettoScalar
  pk : @ristretto.RistrettoPoint
}

///|
pub fn VoprfServer::new(sk : @ristretto.RistrettoScalar) -> VoprfServer {
  { sk, pk: @ristretto.RistrettoPoint::generator().mul(sk), }
}

///|
pub fn VoprfServer::public_key(self : VoprfServer) -> @ristretto.RistrettoPoint {
  self.pk
}

///|
pub fn VoprfServer::blind_evaluate_with(
  self : VoprfServer,
  blinded_bytes : BytesView,
  nonce : @ristretto.RistrettoScalar,
) -> (Bytes, DleqProof) raise @spec.Broken {
  let b = @ristretto.RistrettoPoint::decode(blinded_bytes)
  let ev = b.mul(self.sk)
  let proof = dleq_prove(b'\x01', self.sk, self.pk, b, ev, nonce)
  (ev.encode(), proof)
}

///|
/// VOPRF client finalize (`mode = 0x01`): verifies the DLEQ proof before unblinding.
pub fn voprf_finalize(
  input : BytesView,
  state : BlindState,
  evaluated_bytes : BytesView,
  proof : DleqProof,
  pk_s : @ristretto.RistrettoPoint,
) -> Bytes raise @spec.Broken {
  let ev = @ristretto.RistrettoPoint::decode(evaluated_bytes)
  guard dleq_verify(b'\x01', pk_s, state.blinded, ev, proof) else {
    raise @spec.Broken::Tag
  }
  let unblinded = ev.mul(state.blind.inv()).encode()
  finalize_hash(input, unblinded[:], None)
}

///|
/// POPRF (`mode = 0x02`) tweak derivation: `t = sk + HashToScalar("Info", info)`.
fn poprf_tweak(
  sk : @ristretto.RistrettoScalar,
  info : BytesView,
) -> @ristretto.RistrettoScalar raise @spec.Broken {
  let framed = concat([b"Info"[:], i2osp2(info.length())[:], info])
  let t = sk.add(hash_to_scalar(b'\x02', framed[:], b"HashToScalar-"[:]))
  t.inv()
}

///|
/// Partially Oblivious PRF server (`mode = 0x02`).
pub struct PoprfServer {
  sk : @ristretto.RistrettoScalar
  pk : @ristretto.RistrettoPoint
}

///|
pub fn PoprfServer::new(sk : @ristretto.RistrettoScalar) -> PoprfServer {
  { sk, pk: @ristretto.RistrettoPoint::generator().mul(sk), }
}

///|
pub fn PoprfServer::public_key(self : PoprfServer) -> @ristretto.RistrettoPoint {
  self.pk
}

///|
pub fn PoprfServer::blind_evaluate_with(
  self : PoprfServer,
  blinded_bytes : BytesView,
  info : BytesView,
  nonce : @ristretto.RistrettoScalar,
) -> (Bytes, DleqProof) raise @spec.Broken {
  let b = @ristretto.RistrettoPoint::decode(blinded_bytes)
  let t = poprf_tweak(self.sk, info)
  let ev = b.mul(t)
  let proof = dleq_prove(
    b'\x02',
    t,
    @ristretto.RistrettoPoint::generator().mul(t),
    b,
    ev,
    nonce,
  )
  (ev.encode(), proof)
}

///|
/// POPRF client finalize (`mode = 0x02`).
pub fn poprf_finalize(
  input : BytesView,
  info : BytesView,
  state : BlindState,
  evaluated_bytes : BytesView,
  proof : DleqProof,
  tweaked_pk : @ristretto.RistrettoPoint,
) -> Bytes raise @spec.Broken {
  let ev = @ristretto.RistrettoPoint::decode(evaluated_bytes)
  guard dleq_verify(b'\x02', tweaked_pk, state.blinded, ev, proof) else {
    raise @spec.Broken::Tag
  }
  let unblinded = ev.mul(state.blind.inv()).encode()
  finalize_hash(input, unblinded[:], Some(info))
}
