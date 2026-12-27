// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Which digest a signature is taken over.
///
/// PKCS#1 v1.5 embeds an ASN.1 algorithm identifier in the block it signs, so
/// the scheme cannot be written over an arbitrary hash the way HMAC can: only a
/// digest with a registered identifier is signable. That constraint is this
/// enum, and it is why the set is closed rather than a [`@spec.Hash`].
///
/// The set is every digest an RSA encoding has a registered identifier for, in
/// both families the library carries: SHA-2 including its two truncated forms,
/// and SHA-3. The truncated forms are digests in their own right with their own
/// initial vectors, not a SHA-512 cut short, and they carry their own
/// identifiers.
#derive(Eq, Debug)
pub(all) enum Digest {
  Sha1
  Sha224
  Sha256
  Sha384
  Sha512
  Sha512_224
  Sha512_256
  Sha3_224
  Sha3_256
  Sha3_384
  Sha3_512
}

///|
pub extend Digest with Eq::{equal, not_equal}

///|
pub extend Digest with Debug::{to_repr}

///|
/// How long a PSS salt is.
///
/// RFC 8017 §9.1 lets the signer choose and recommends the digest's own length,
/// which is what TLS 1.3 and JOSE's PS256 require; [`Auto`] is that. On
/// verification it reads the length back out of the block instead, because a
/// peer that signed chose its own, and refusing anything but one length would
/// refuse most of the signatures in the world. [`Exact`] holds both directions
/// to the number given — zero included, which is a salt of no bytes and a
/// deterministic signature, not a wildcard.
#derive(Eq, Debug)
pub(all) enum Salt {
  Auto
  Exact(Int32)
}

///|
pub extend Salt with Eq::{equal, not_equal}

///|
pub extend Salt with Debug::{to_repr}

///|
/// SHAKE as RSASSA-PSS takes it (RFC 8702), at the output length that profile
/// fixes for each variant: 32 octets from SHAKE128, 64 from SHAKE256.
///
/// A SHAKE's output length is part of the call rather than of the function's
/// name, so it cannot be a [`Digest`]: a `Digest` is something a `DigestInfo`
/// carries an object identifier for, and no identifier exists for a SHAKE
/// digest inside a PKCS#1 v1.5 block. RFC 8702 is what pins the two lengths,
/// and the digest and the mask are the same SHAKE in both variants, so naming
/// one variant names one scheme.
#derive(Eq, Debug)
pub(all) enum Xof {
  Shake128
  Shake256
}

///|
pub extend Xof with Eq::{equal, not_equal}

///|
pub extend Xof with Debug::{to_repr}

///|
/// The digest length RFC 8702 gives `self`, in octets — the `hLen` of every
/// block made under it.
pub fn Xof::size(self : Xof) -> Int32 {
  match self {
    Shake128 => 32
    Shake256 => 64
  }
}

///|
/// Which padding a signature uses.
///
/// `Pkcs1` is the deterministic block of RFC 8017 §9.2, which JOSE calls RS256
/// and almost every certificate in existence carries. `Pss` is the probabilistic
/// scheme of §9.1, which JOSE calls PS256 and which new designs should prefer —
/// its security rests on a proof rather than on the absence of a known attack.
///
/// `PssMgf` is the same scheme with MGF1 masking under a hash of its own, which
/// §9.1 defines as a parameter separate from the message's: every profile in use
/// sets the two alike, which is what [`Pss`] is, but blocks exist that carry
/// SHA-1 under a SHA-256 message, and verifying one must not mean weakening the
/// message hash to match.
///
/// `PssShake` is the third form: RFC 8702's RSASSA-PSS over SHAKE, where the
/// message hash and the mask are one extendable-output function and the mask is
/// that function run natively over the seed rather than MGF1's counter. Its two
/// object identifiers — `id-RSASSA-PSS-SHAKE128` and `...-SHAKE256` — carry no
/// parameters, because the hash, the mask, the salt length and the trailer are
/// all fixed by the identifier rather than chosen per signature.
#derive(Eq, Debug)
pub(all) enum Scheme {
  Pkcs1
  Pss(salt~ : Salt)
  PssMgf(salt~ : Salt, mgf~ : Digest)
  PssShake(salt~ : Salt, xof~ : Xof)
}

///|
pub extend Scheme with Eq::{equal, not_equal}

///|
pub extend Scheme with Debug::{to_repr}

///|
/// An RSA verification key: modulus and public exponent.
struct PublicKey {
  n : BigInt
  e : BigInt
  size : Int32
  digest : Digest
  scheme : Scheme
}

///|
/// An RSA signing key: modulus, public exponent and private exponent.
///
/// The CRT factors, when carried, speed signing up fourfold: each half is an
/// exponentiation to half the modulus width. They are optional, because a key
/// read from its three numbers is the shape every JWK and every hand-written
/// test gives, and without them the key still signs and decrypts — by the same
/// fixed-width private exponentiation, only in one half rather than two. A key
/// that carries them checks them against `d` when it is read, and refuses a
/// factor that does not fit: a CRT implementation without that check leaks the
/// factorisation to a single bit-flip, and this one will not make that the
/// default.
struct PrivateKey {
  n : BigInt
  e : BigInt
  d : BigInt
  size : Int32
  digest : Digest
  scheme : Scheme
  crt : Crt?
}

///|
/// Read a verification key from its modulus and exponent, big-endian.
pub fn PublicKey::new(
  modulus : BytesView,
  exponent : BytesView,
  digest~ : Digest = Sha256,
  scheme~ : Scheme = Pkcs1,
) -> PublicKey raise @spec.Broken {
  let n = BigInt::from_octets(modulus)
  guard n > (0 : BigInt) else { raise @spec.Size(want=1, got=0) }
  { n, e: BigInt::from_octets(exponent), size: octets(n), digest, scheme, }
}

///|
/// Read a signing key from its modulus and its two exponents, big-endian.
pub fn PrivateKey::new(
  modulus : BytesView,
  exponent : BytesView,
  private_exponent : BytesView,
  digest~ : Digest = Sha256,
  scheme~ : Scheme = Pkcs1,
) -> PrivateKey raise @spec.Broken {
  let n = BigInt::from_octets(modulus)
  guard n > (0 : BigInt) else { raise @spec.Size(want=1, got=0) }
  {
    n,
    e: BigInt::from_octets(exponent),
    d: BigInt::from_octets(private_exponent),
    size: octets(n),
    digest,
    scheme,
    crt: None,
  }
}

///|
/// Read a signing key that also carries its CRT factors: the modulus, the two
/// exponents and the two primes, all big-endian. The factors are checked against
/// `d` before the key is returned, so a pair that does not fit the exponent is
/// refused here rather than producing a signature that leaks.
pub fn PrivateKey::new_crt(
  modulus : BytesView,
  exponent : BytesView,
  private_exponent : BytesView,
  prime_p : BytesView,
  prime_q : BytesView,
  digest~ : Digest = Sha256,
  scheme~ : Scheme = Pkcs1,
) -> PrivateKey raise @spec.Broken {
  let n = BigInt::from_octets(modulus)
  guard n > (0 : BigInt) else { raise @spec.Size(want=1, got=0) }
  let e = BigInt::from_octets(exponent)
  let d = BigInt::from_octets(private_exponent)
  let p = BigInt::from_octets(prime_p)
  let q = BigInt::from_octets(prime_q)
  guard p * q == n else { raise @spec.Weak }
  {
    n,
    e,
    d,
    size: octets(n),
    digest,
    scheme,
    crt: Some(Crt::new([p, q], d, e)),
  }
}

///|
/// Read a signing key whose modulus is the product of three primes, as PKCS#1's
/// multi-prime form allows. The three are checked against the modulus and
/// against `d` before the key is returned, the same way the two-prime form is.
///
/// A key like this signs and decrypts through three fixed-width
/// exponentiations, one per prime, each a third of the modulus's width — the
/// reason multi-prime keys exist at all. Everything else about it is ordinary:
/// the public operation never learns how many factors there are.
pub fn PrivateKey::new_crt3(
  modulus : BytesView,
  exponent : BytesView,
  private_exponent : BytesView,
  prime_p : BytesView,
  prime_q : BytesView,
  prime_r : BytesView,
  digest~ : Digest = Sha256,
  scheme~ : Scheme = Pkcs1,
) -> PrivateKey raise @spec.Broken {
  let n = BigInt::from_octets(modulus)
  guard n > (0 : BigInt) else { raise @spec.Size(want=1, got=0) }
  let e = BigInt::from_octets(exponent)
  let d = BigInt::from_octets(private_exponent)
  let p = BigInt::from_octets(prime_p)
  let q = BigInt::from_octets(prime_q)
  let r = BigInt::from_octets(prime_r)
  guard p * q * r == n else { raise @spec.Weak }
  {
    n,
    e,
    d,
    size: octets(n),
    digest,
    scheme,
    crt: Some(Crt::new([p, q, r], d, e)),
  }
}

///|
/// The public half of a signing key — what verifies what it signs.
pub fn PrivateKey::public(self : PrivateKey) -> PublicKey {
  {
    n: self.n,
    e: self.e,
    size: self.size,
    digest: self.digest,
    scheme: self.scheme,
  }
}

///|
/// The same key, signing under `digest` and `scheme` instead of the ones it was built with —
/// TLS 1.3 negotiates the PSS digest per handshake, an X.509 issuer names its own per
/// certificate.
pub fn PrivateKey::with_scheme(
  self : PrivateKey,
  digest~ : Digest,
  scheme~ : Scheme,
) -> PrivateKey {
  { ..self, digest, scheme, }
}

///|
/// The same key, verifying under `digest` and `scheme`.
pub fn PublicKey::with_scheme(
  self : PublicKey,
  digest~ : Digest,
  scheme~ : Scheme,
) -> PublicKey {
  { ..self, digest, scheme, }
}

///|
/// The modulus width in bytes, which is also the signature width.
pub fn PublicKey::size(self : PublicKey) -> Int32 {
  self.size
}

///|
/// The modulus width in bytes, which is also the signature width.
pub fn PrivateKey::size(self : PrivateKey) -> Int32 {
  self.size
}

///|
/// The modulus, big-endian and fixed-width.
pub fn PublicKey::modulus(self : PublicKey) -> Bytes {
  self.n.to_octets(length=self.size)
}

///|
/// The public exponent, big-endian with no leading zeroes.
pub fn PublicKey::exponent(self : PublicKey) -> Bytes {
  self.e.to_octets()
}

///|
pub extend PrivateKey with @spec.Signer::{sign}

///|
/// Sign a message, returning a signature exactly as wide as the modulus.
pub impl @spec.Signer for PrivateKey with fn sign(
  self : PrivateKey,
  msg : BytesView,
) -> Bytes {
  let em = match self.scheme {
    Pkcs1 => pkcs1_encode(self.digest, msg, self.size)
    Pss(salt~) | PssMgf(salt~, mgf=_) => {
      // `Auto` signs at the digest's own length, the RFC's recommendation.
      let d = Fixed(self.digest)
      pss_encode(
        d,
        Fixed(mask_of(self.scheme, self.digest)),
        msg,
        bit_len(self.n),
        pss_salt_len(salt, pss_hash_size(d)),
        self.d,
      )
    }
    PssShake(salt~, xof~) => {
      // The same reading, at the length RFC 8702 fixes for the variant.
      let d = Shake(xof)
      pss_encode(
        d,
        d,
        msg,
        bit_len(self.n),
        pss_salt_len(salt, pss_hash_size(d)),
        self.d,
      )
    }
  }
  blind_op(self, BigInt::from_octets(em[:])).to_octets(length=self.size)
}

///|
/// The private exponentiation, the thing every signing key spends its time on:
/// `value^d mod n`, done in fixed width and blinded when a blinder can be had.
///
/// Blinding: a random `r` under the modulus multiplies the value in before the
/// exponentiation and `r^-1` divides it out after, so the value the
/// exponentiation actually sees is `value * r^e mod n` — a fresh random on
/// every call — and the result comes back to exactly `value^d mod n`. The
/// output does not depend on `r`, so signing stays deterministic, but the
/// running time stops following the value. Without the blind, the time the
/// exponentiation takes leaks the Hamming weight of the value, which over
/// enough signatures hands over `d`.
///
/// `r` is drawn from the platform's entropy. A host with no entropy — the
/// browser's wasm-gc, the test runners on some targets — cannot draw one, and
/// the operation is best-effort rather than a gate: it still runs the same
/// fixed-width exponentiation, just on the value itself. The fixed width is
/// what keeps the operation uniform in the exponent's bits; the blinder is
/// what decouples the running time from the value, and it is present wherever
/// the platform can give one. The auxiliary `r^e` and `r^-1` use the public
/// exponent and a random value, so they may take the ordinary route; the
/// secret exponentiation is the one that must be fixed width.
