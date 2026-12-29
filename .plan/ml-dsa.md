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
- The build is Gradle (merged from main), using the mise Java (25.0.5). Before the merge the Savant build tested with 25.0.3
  and Maven with 25.0.5; both JDKs passed. Behavior that differs by JDK (seed encoding) is exercised on whichever JDK runs.
- Performance tests: `gradle test -Pperformance` / `gradle testFips -Pperformance`. BaseTest.beforeSuite is alwaysRun so the
  FIPS provider is installed when tests are filtered by group (previously the FIPS performance run measured SUN).
- Seed derivation assumes the provider draws exactly one 32 byte value from SecureRandom. Guarded by a SecureRandomSpi that
  refuses anything else (generateSeed, setSeed, other lengths, a second read), a check that the seed was read once, and a
  once-per-provider known answer test of the all-zero seed public keys (RFC 9964 Appendix A, verified on 25.0.3 / 25.0.5).
- OpenIDConnect at_hash/c_hash: no hash defined for ML-DSA; left unsupported (throws).
- module-info.java (java9) does not export io.fusionauth.jwt.ed (pre-existing); mldsa export added.

## Gaps vs latte-java/jwt d74c964 (2026-12-20, probed on Java 25.0.5) - resolved
- Malformed / wrong-length signatures now throw InvalidJWTSignatureException (FIPS 204 length check, SignatureException
  from verify treated as invalid).
- JWK parse requires priv to be 32 bytes and to derive pub.
- JWK build from an ML-DSA private key emits priv + pub when the PKCS#8 encoding carries the seed (Java 25.0.5+ default);
  keys without the seed (every key before 25.0.5, expandedKey PEMs) still throw.
- Seed derivation hardened: strict SecureRandomSpi, single-read assertion, once-per-provider zero-seed known answer test.
- Strict RFC 9881 decoding for ML-DSA only: absent AlgorithmIdentifier parameters, no unused bits in the SPKI BIT STRING
  (decoder and MLDSAVerifier), no trailing data after the CHOICE or the key, CHOICE tags compared by raw byte. Tag.is was
  left unchanged because other key types depend on it. v2 OneAsymmetricKey publicKey is ignored.
- RFC 9881 Appendix C (all parameter sets, certificates, C.4 both inconsistent) and RFC 9964 Appendix A.1 (44, 65, 87)
  vectors were extracted from the RFC text and are tested. The fork's copies matched the RFC byte for byte.

## Known limitations
- RFC 9881 C.4 examples 2 and 3 (expandedKey only, inconsistent tr / t0) are accepted, by the JDK and by the fork as well.
  Detecting them requires regenerating t from s1, s2 and A (FIPS 204 internals). A tr-inconsistent key produces signatures
  that do not verify; a t0-inconsistent key produces signatures that do verify.
