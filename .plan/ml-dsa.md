# ML-DSA support (2026-12-07)

## Decisions
- Algorithms ML_DSA_44/65/87 serialize as "ML-DSA-44" etc. via @JsonProperty (RFC 9964 JOSE names).
- JWK kty AKP with `pub`/`priv`; thumbprint members alg, kty, pub (RFC 9964).
- Rely on the JDK 25 SUN ML-DSA implementation; pure ML-DSA with empty context (RFC 9964 requirement, JCA default).
- PEM PKCS#8: JDK 25 KeyFactory only accepts the expandedKey form. Seed / both forms are handled by deriving the key pair
  from the seed via KeyPairGenerator + fixed SecureRandom (same technique as the EdDSA public key derivation). "both" is checked
  for seed/expanded consistency (RFC 9881 8.1) by comparing the complete expanded key with the expansion of the seed. A sign /
  verify check is not sufficient, a modified K still produces valid signatures. The derived expanded key is read from the
  KeyFactory raw (EncodedKeySpec) key spec, falling back to the PKCS#8 encoding when it holds the expandedKey or both format.
- DerInputStream rejects lengths that exceed the available input. Previously missing bytes were filled with 0xFF, so a
  truncated seed could be accepted as a different key.
- Building a JWK from an ML-DSA private key throws: RFC 9964 requires priv = seed, and JCA private keys only expose the expanded key.

## Risks / open questions
- bc-fips 2.1.2/2.1.3 have no ML-DSA. In FIPS mode keys fall through to SUN; BCFIPS X.509 CertificateFactory returns a null
  public key for ML-DSA certs (tests skip cert checks in FIPS mode).
- "both" decoding fails if a provider exposes neither a raw expanded key nor an expanded PKCS#8 encoding for the seed derived
  key. JDK 25.0.3 returns the expanded key as the raw key; not verified on 25.0.5+ (seed default PKCS#8 encoding).
- Seed derivation assumes the provider draws exactly one 32 byte value from SecureRandom (guarded: throws otherwise).
- OpenIDConnect at_hash/c_hash: no hash defined for ML-DSA; left unsupported (throws).
- module-info.java (java9) does not export io.fusionauth.jwt.ed (pre-existing); mldsa export added.
