# ML-DSA support (2026-12-07)

## Decisions
- Algorithms ML_DSA_44/65/87 serialize as "ML-DSA-44" etc. via @JsonProperty (RFC 9964 JOSE names).
- JWK kty AKP with `pub`/`priv`; thumbprint members alg, kty, pub (RFC 9964).
- Rely on the JDK 25 SUN ML-DSA implementation; pure ML-DSA with empty context (RFC 9964 requirement, JCA default).
- PEM PKCS#8: JDK 25 KeyFactory only accepts the expandedKey form. Seed / both forms are handled by deriving the key pair
  from the seed via KeyPairGenerator + fixed SecureRandom (same technique as the EdDSA public key derivation). "both" is checked
  for seed/expanded consistency (RFC 9881 8.1) by comparing the complete expanded key with the expansion of the seed. A sign /
  verify check is not sufficient, a modified K still produces valid signatures. The derived expanded key is read from the
  KeyFactory raw (EncodedKeySpec) key spec (expanded key before Java 25.0.5), or from the PKCS#8 encoding when it holds the
  expandedKey or both format. As of Java 25.0.5 the JDK only retains the seed (raw spec is the 34 byte seed CHOICE), so the
  check falls back to KeyFactory.generatePrivate on the original both encoding, which the JDK validates ("seed and
  expandedKey do not match"; verified for modified K and t0).
- DerInputStream rejects lengths that exceed the available input. Previously missing bytes were filled with 0xFF, so a
  truncated seed could be accepted as a different key.
- Building a JWK from an ML-DSA private key throws: RFC 9964 requires priv = seed, and JCA private keys only expose the expanded key.

## Risks / open questions
- bc-fips 2.1.2/2.1.3 have no ML-DSA. In FIPS mode keys fall through to SUN; BCFIPS X.509 CertificateFactory returns a null
  public key for ML-DSA certs (tests skip cert checks in FIPS mode).
- The Java 25.0.5+ "both" fallback relies on the provider validating seed / expanded key consistency when it parses the both
  format. The SUN provider does; a provider that accepted both without checking would not be caught.
- Savant fails to start under Java 25 ("Unsupported class file major version 69"); run it with Java 21, e.g.
  mise exec java@21 -- sb test. Savant tests with ~/dev/java/current25 (25.0.3), Maven with the mise Java (25.0.5).
- Seed derivation assumes the provider draws exactly one 32 byte value from SecureRandom. Guarded by a SecureRandomSpi that
  refuses anything else (generateSeed, setSeed, other lengths, a second read), a check that the seed was read once, and a
  once-per-provider known answer test of the all-zero seed public keys (RFC 9964 Appendix A, verified on 25.0.3 / 25.0.5).
- OpenIDConnect at_hash/c_hash: no hash defined for ML-DSA; left unsupported (throws).
- module-info.java (java9) does not export io.fusionauth.jwt.ed (pre-existing); mldsa export added.

## Gaps vs latte-java/jwt d74c964 (2026-12-20, probed on Java 25.0.5)
- MLDSAVerifier: wrong-length / malformed signatures throw JWTVerifierException (JDK SignatureException), not
  InvalidJWTSignatureException. Fork checks the FIPS 204 signature length and maps SignatureException to invalid signature.
- JWK parse ignores priv: a priv that is not 32 bytes, or does not derive pub, is accepted (RFC 9964 says the length MUST be checked).
- JWK build from an ML-DSA private key always throws. On 25.0.5+ the JDK encodes seed-derived and generated keys in the
  seed form, so the seed is available from getEncoded() and priv + pub can be emitted.
- Seed derivation SecureRandom only overrides nextBytes(byte[]); generateSeed / nextBytes(byte[], params) / setSeed would
  fall through to real randomness, and nothing asserts the seed was read once. Fork refuses those, asserts one read, and runs a
  per-provider zero-seed known-answer test.
- Strictness (JDK accepts, fork rejects): SPKI BIT STRING with unused bits; NULL AlgorithmIdentifier parameters;
  trailing data inside the private key CHOICE or after the PKCS#8 sequence; [4] context tag accepted as the expandedKey
  OCTET STRING (Tag.is compares only the tag number).
- Tests: no RFC 9964 Appendix A JWK vectors or RFC 9881 example keys.
