// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "OPRF blind-evaluate-finalize matches across blind factors" {
  let sk = @ristretto.RistrettoScalar::from_bytes_wide(
    b"server-secret-key-bytes-32-long!"[:],
  )
  let server = @oprf.OprfServer::new(sk)
  let input = b"user-password"[:]
  let r1 = @ristretto.RistrettoScalar::from_bytes_wide(b"blind-one-123456"[:])
  let r2 = @ristretto.RistrettoScalar::from_bytes_wide(b"blind-two-abcdef"[:])
  let s1 = @oprf.blind_with(b'\x00', input, r1)
  let s2 = @oprf.blind_with(b'\x00', input, r2)
  assert_true(s1.encode() != s2.encode())
  let e1 = server.blind_evaluate(s1.encode()[:])
  let e2 = server.blind_evaluate(s2.encode()[:])
  let out1 = @oprf.OprfClient::finalize(input, s1, e1[:])
  let out2 = @oprf.OprfClient::finalize(input, s2, e2[:])
  assert_eq(out1, out2)
  assert_eq(out1.length(), 64)
}

///|
test "VOPRF DLEQ proof accepts honest and rejects forged proof" {
  let sk = @ristretto.RistrettoScalar::from_bytes_wide(b"voprf-server-key"[:])
  let server = @oprf.VoprfServer::new(sk)
  let r = @ristretto.RistrettoScalar::from_bytes_wide(b"client-blind-val"[:])
  let k = @ristretto.RistrettoScalar::from_bytes_wide(b"dleq-proof-nonce"[:])
  let state = @oprf.blind_with(b'\x01', b"alice"[:], r)
  let (ev, proof) = server.blind_evaluate_with(state.encode()[:], k)
  let out = @oprf.voprf_finalize(
    b"alice"[:],
    state,
    ev[:],
    proof,
    server.public_key(),
  )
  assert_eq(out.length(), 64)
  // Tamper proof scalar
  let bad_proof : @oprf.DleqProof = {
    c: proof.c,
    s: proof.s.add(@ristretto.RistrettoScalar::one()),
  }
  let mut rejected = false
  try {
    let _ = @oprf.voprf_finalize(
      b"alice"[:],
      state,
      ev[:],
      bad_proof,
      server.public_key(),
    )
  } catch {
    @spec.Broken::Tag => rejected = true
    _ => ()
  }
  assert_true(rejected)
}
