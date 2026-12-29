/*
 * Copyright (c) 2020-2025, FusionAuth, All Rights Reserved
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND,
 * either express or implied. See the License for the specific
 * language governing permissions and limitations under the License.
 */

package io.fusionauth.security;

import io.fusionauth.der.DerInputStream;
import io.fusionauth.der.DerOutputStream;
import io.fusionauth.der.DerValue;
import io.fusionauth.der.ObjectIdentifier;
import io.fusionauth.der.Tag;

import java.io.IOException;
import java.security.AsymmetricKey;
import java.security.InvalidAlgorithmParameterException;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.SecureRandomSpi;
import java.security.interfaces.ECKey;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.EdECKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.RSAKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import static io.fusionauth.der.ObjectIdentifier.ECDSA_P256;
import static io.fusionauth.der.ObjectIdentifier.ECDSA_P384;
import static io.fusionauth.der.ObjectIdentifier.ECDSA_P521;
import static io.fusionauth.der.ObjectIdentifier.EdDSA_25519;
import static io.fusionauth.der.ObjectIdentifier.EdDSA_448;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_44;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_65;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_87;

/**
 * @author Daniel DeGroff
 */
public class KeyUtils {
  /**
   * The SHA-256 of the raw public key derived from the all-zero seed for each ML-DSA parameter set. The ML-DSA-44 and
   * ML-DSA-65 public keys are the RFC 9964 Appendix A JWK examples, and the ML-DSA-87 public key is the RFC 9964 Appendix A
   * COSE example.
   */
  private static final String[][] MLDSAZeroSeedPublicKeySHA256 = {
      {"ML-DSA-44", "eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1"},
      {"ML-DSA-65", "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911"},
      {"ML-DSA-87", "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa"}
  };

  private static final Set<String> MLDSAVerifiedProviders = ConcurrentHashMap.newKeySet();

  /**
   * @param key the key
   * @return the name of the curve used by the key or null if it cannot be identified.
   */
  public static String getCurveName(Key key) throws IOException {
    // Match up the Curve Object Identifier to a string value
    String oid = getCurveOID(key).decode();
    return switch (oid) {
      case ECDSA_P256 -> "P-256";
      case ECDSA_P384 -> "P-384";
      case ECDSA_P521 -> "P-521";
      case EdDSA_25519 -> "Ed25519";
      case EdDSA_448 -> "Ed448";
      default -> null;
    };
  }

  /**
   * @param key the key
   * @return the Object Identifier (OID) of the curve used by the key.
   */
  public static ObjectIdentifier getCurveOID(Key key) throws IOException {
    DerValue[] sequence = new DerInputStream(key.getEncoded()).getSequence();
    if (key instanceof PrivateKey) {
      if (key instanceof EdECPrivateKey) {
        return sequence[1].getOID();
      }

      // Read the first value in the sequence, it is the algorithm OID, the second will be the curve
      sequence[1].getOID();
      return sequence[1].getOID();
    } else {
      if (key instanceof EdECPublicKey) {
        return sequence[0].getOID();
      }

      // Read the first value in the sequence, it is the algorithm OID, the second will be the curve
      sequence[0].getOID();
      return sequence[0].getOID();
    }
  }

  /**
   * Calculate the public key for the provided EdDSA private key.
   *
   * @param privateKey the private EdDSA key
   * @param curve      the curve used by the private key
   * @return the public key
   */
  public static byte[] deriveEdDSAPublicKeyFromPrivate(byte[] privateKey, String curve) throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(curve);

    // Ensure the curve is expected, and we can identify the expected key length.
    String algorithm = keyPairGenerator.getAlgorithm();
    int expectedByteLength = switch (algorithm) {
      case "Ed25519" -> 32;
      case "Ed448" -> 57;
      default ->
          throw new IllegalArgumentException("You specified an unsupported algorithm. The algorithm [" + algorithm + "]"
              + " is not supported. You must use Ed25519 or Ed448.");
    };

    // Ensure the caller provided a key of the correct length.
    if (privateKey.length != expectedByteLength) {
      throw new IllegalArgumentException("The provided privateKey length is unexpected. Expected [" + expectedByteLength + "] but found [" + privateKey.length + "]");
    }

    keyPairGenerator.initialize(new NamedParameterSpec(curve), new SecureRandom() {
      public void nextBytes(byte[] bytes) {
        // Note that because we pass the curve to the NamedParameterSpec constructor, it would be unexpected that the provided
        // byte array would not fit the expected key length. As a fail save, ensure it fits.
        if (bytes.length != privateKey.length) {
          throw new IllegalStateException("Provided bytes array is not large enough for the key. Expected [" + privateKey.length + "] but found [" + bytes.length + "]");
        }
        System.arraycopy(privateKey, 0, bytes, 0, privateKey.length);
      }
    });
    byte[] spki = keyPairGenerator.generateKeyPair().getPublic().getEncoded();
    return Arrays.copyOfRange(spki, spki.length - privateKey.length, spki.length);
  }

  /**
   * Build an ML-DSA public key from the raw public key as defined by FIPS 204.
   *
   * @param publicKey    the raw public key bytes
   * @param parameterSet the ML-DSA parameter set, one of ML-DSA-44, ML-DSA-65 or ML-DSA-87
   * @return the public key
   */
  public static PublicKey buildMLDSAPublicKey(byte[] publicKey, String parameterSet) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    int expectedLength = getMLDSAPublicKeyLength(parameterSet);
    if (publicKey == null || publicKey.length != expectedLength) {
      throw new IllegalArgumentException("The provided ML-DSA public key length is unexpected. Expected [" + expectedLength + "] but found [" + (publicKey == null ? null : publicKey.length) + "]");
    }

    // The OID is 2.16.840.1.101.3.4.3.{17|18|19}
    byte[] oid = new byte[]{(byte) 0x60, (byte) 0x86, (byte) 0x48, (byte) 0x01, (byte) 0x65, (byte) 0x03, (byte) 0x04, (byte) 0x03,
        switch (parameterSet) {
          case "ML-DSA-44" -> (byte) 0x11;
          case "ML-DSA-65" -> (byte) 0x12;
          default -> (byte) 0x13;
        }};

    // The BIT STRING value is prefixed by a single byte indicating the number of unused bits.
    byte[] bitString = new byte[publicKey.length + 1];
    System.arraycopy(publicKey, 0, bitString, 1, publicKey.length);

    // SubjectPublicKeyInfo ::= SEQUENCE {
    //   algorithm         AlgorithmIdentifier,
    //   subjectPublicKey  BIT STRING
    // }
    //
    // AlgorithmIdentifier ::= SEQUENCE {
    //   algorithm       OBJECT IDENTIFIER   - parameters are absent for ML-DSA
    // }
    byte[] encoded = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
                .writeValue(new DerValue(Tag.ObjectIdentifier, oid))))
            .writeValue(new DerValue(Tag.BitString, bitString))))
        .toByteArray();

    return KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(encoded));
  }

  /**
   * Derive an ML-DSA key pair from the 32 byte seed (ξ) as described by FIPS 204 Algorithm 6 ML-DSA.KeyGen_internal.
   * <p>
   * RFC 9881 recommends storing ML-DSA private keys as the seed, and RFC 9964 requires the JWK <code>priv</code> value to be
   * the seed. The JCA does not provide a way to build a private key from a seed prior to Java 25.0.5, so this is accomplished
   * by providing the seed to the key pair generator as the source of randomness. FIPS 204 Algorithm 1 ML-DSA.KeyGen draws
   * exactly one 32 byte value from the random bit generator and passes it to ML-DSA.KeyGen_internal.
   * <p>
   * The source of randomness refuses any request other than a single 32 byte read, and the derivation fails if the provider
   * does not read the seed. Before the key pair generator of a provider is used for the first time, it must also reproduce the
   * public key of the all-zero seed for every parameter set. These are the RFC 9964 Appendix A example keys. Either failure
   * means the provider is not running FIPS 204 Algorithm 1 as specified, and the key pair would not belong to the seed.
   *
   * @param seed         the 32 byte seed
   * @param parameterSet the ML-DSA parameter set, one of ML-DSA-44, ML-DSA-65 or ML-DSA-87
   * @return the key pair
   */
  public static java.security.KeyPair deriveMLDSAKeyPairFromSeed(byte[] seed, String parameterSet) throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    // Ensure the parameter set is expected
    getMLDSAPublicKeyLength(parameterSet);

    if (seed == null || seed.length != 32) {
      throw new IllegalArgumentException("The provided ML-DSA seed length is unexpected. Expected [32] but found [" + (seed == null ? null : seed.length) + "]");
    }

    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(parameterSet);
    requireMLDSAKnownAnswers(keyPairGenerator.getProvider());
    return generateMLDSAKeyPair(keyPairGenerator, seed, parameterSet);
  }

  /**
   * Derive an ML-DSA key pair from the 32 byte seed (ξ) using the key pair generator of the provided provider, with the same
   * checks as {@link #deriveMLDSAKeyPairFromSeed(byte[], String)}.
   *
   * @param seed         the 32 byte seed
   * @param parameterSet the ML-DSA parameter set, one of ML-DSA-44, ML-DSA-65 or ML-DSA-87
   * @param provider     the provider of the ML-DSA key pair generator
   * @return the key pair
   */
  public static java.security.KeyPair deriveMLDSAKeyPairFromSeed(byte[] seed, String parameterSet, Provider provider) throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    Objects.requireNonNull(provider);

    // Ensure the parameter set is expected
    getMLDSAPublicKeyLength(parameterSet);

    if (seed == null || seed.length != 32) {
      throw new IllegalArgumentException("The provided ML-DSA seed length is unexpected. Expected [32] but found [" + (seed == null ? null : seed.length) + "]");
    }

    KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(parameterSet, provider);
    requireMLDSAKnownAnswers(provider);
    return generateMLDSAKeyPair(keyPairGenerator, seed, parameterSet);
  }

  private static java.security.KeyPair generateMLDSAKeyPair(KeyPairGenerator keyPairGenerator, byte[] seed, String parameterSet) throws InvalidAlgorithmParameterException {
    MLDSASeedRandomSpi spi = new MLDSASeedRandomSpi(seed);
    try {
      // The SecureRandom constructor that accepts an SPI is protected, the anonymous subclass routes every request to the SPI
      keyPairGenerator.initialize(new NamedParameterSpec(parameterSet), new SecureRandom(spi, null) {
      });

      java.security.KeyPair keyPair = keyPairGenerator.generateKeyPair();
      if (spi.reads != 1) {
        throw new IllegalStateException("Unable to derive the ML-DSA key pair from the seed. Expected the provider to read the seed exactly once, but it was read [" + spi.reads + "] times.");
      }

      return keyPair;
    } finally {
      spi.clear();
    }
  }

  private static void requireMLDSAKnownAnswers(Provider provider) throws NoSuchAlgorithmException, InvalidAlgorithmParameterException {
    if (MLDSAVerifiedProviders.contains(provider.getName())) {
      return;
    }

    for (String[] knownAnswer : MLDSAZeroSeedPublicKeySHA256) {
      KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(knownAnswer[0], provider);
      PublicKey publicKey = generateMLDSAKeyPair(keyPairGenerator, new byte[32], knownAnswer[0]).getPublic();

      byte[] digest;
      try {
        digest = MessageDigest.getInstance("SHA-256").digest(getMLDSAPublicKeyBytes(publicKey));
      } catch (IOException e) {
        throw new IllegalStateException("Unable to read the ML-DSA public key generated by the [" + provider.getName() + "] provider.", e);
      }

      if (!MessageDigest.isEqual(digest, HexFormat.of().parseHex(knownAnswer[1]))) {
        throw new IllegalStateException("Unable to derive the ML-DSA key pair from the seed. The [" + provider.getName() + "] provider failed the [" + knownAnswer[0] + "] known answer test.");
      }
    }

    MLDSAVerifiedProviders.add(provider.getName());
  }

  /**
   * Return the ML-DSA parameter set of the provided key. The parameter set reported by the provider is used when available,
   * otherwise the Object Identifier is read from the encoded key.
   *
   * @param key the key
   * @return the parameter set name such as ML-DSA-44, ML-DSA-65 or ML-DSA-87, or null if the key is not an ML-DSA key or the
   *     parameter set cannot be determined.
   */
  public static String getMLDSAParameterSet(Key key) throws IOException {
    if (!isMLDSAKey(key)) {
      return null;
    }

    // A key that cannot be exported, such as one held by an HSM, may not have an encoded form, but may report the parameter set
    if (key instanceof AsymmetricKey asymmetricKey && asymmetricKey.getParams() instanceof NamedParameterSpec spec) {
      String parameterSet = switch (spec.getName()) {
        case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" -> spec.getName();
        default -> null;
      };

      if (parameterSet != null) {
        return parameterSet;
      }
    }

    byte[] encoded = key.getEncoded();
    if (encoded == null) {
      return null;
    }

    // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    // PrivateKeyInfo       ::= SEQUENCE { version Version, algorithm AlgorithmIdentifier, privateKey OCTET STRING }
    DerValue[] sequence = new DerInputStream(encoded).getSequence();
    int index = key instanceof PrivateKey ? 1 : 0;
    if (sequence.length <= index || !sequence[index].tag.is(Tag.Sequence)) {
      return null;
    }

    return getMLDSAParameterSetFromOID(sequence[index].getOID().decode());
  }

  /**
   * @param oid the Object Identifier
   * @return the ML-DSA parameter set name such as ML-DSA-44, ML-DSA-65 or ML-DSA-87, or null if the OID is not an ML-DSA OID.
   */
  public static String getMLDSAParameterSetFromOID(String oid) {
    return switch (oid) {
      case ML_DSA_44 -> "ML-DSA-44";
      case ML_DSA_65 -> "ML-DSA-65";
      case ML_DSA_87 -> "ML-DSA-87";
      default -> null;
    };
  }

  /**
   * Return the 32 byte seed (ξ) of an ML-DSA private key when the PKCS #8 encoding of the private key contains it.
   * <p>
   * RFC 9881 Section 6 defines three formats for the private key. The seed and both formats contain the seed, the
   * expandedKey format does not, and the seed cannot be recovered from the expanded key. The format used by the JDK depends on
   * the jdk.mldsa.pkcs8.encoding security property, which defaults to the seed format as of Java 25.0.5. Prior to Java
   * 25.0.5 the JDK only uses the expandedKey format.
   *
   * @param privateKey the ML-DSA private key
   * @return the seed, or null if the encoded private key does not contain the seed.
   */
  public static byte[] getMLDSASeed(PrivateKey privateKey) throws IOException {
    if (getMLDSAParameterSet(privateKey) == null) {
      throw new IllegalArgumentException("Expected an ML-DSA private key but found [" + privateKey.getAlgorithm() + "]");
    }

    byte[] encoded = privateKey.getEncoded();
    if (encoded == null) {
      return null;
    }

    // PrivateKeyInfo ::= SEQUENCE { version Version, algorithm AlgorithmIdentifier, privateKey OCTET STRING }
    DerValue[] sequence = new DerInputStream(encoded).getSequence();
    if (sequence.length < 3 || !sequence[2].tag.is(Tag.OctetString)) {
      throw new IOException("Could not read the ML-DSA private key. Expected values in the DER encoded sequence in the following format [ Integer | Sequence | OctetString ]");
    }

    // ML-DSA-PrivateKey ::= CHOICE { seed [0] OCTET STRING, expandedKey OCTET STRING, both SEQUENCE { seed, expandedKey } }
    byte[] choice = sequence[2].toByteArray();
    DerValue value = new DerInputStream(choice).readDerValue();
    byte[] seed;
    if (value.tag.rawByte == (byte) 0x80) {
      seed = value.toByteArray();
    } else if (value.tag.rawByte == (byte) 0x30) {
      DerValue[] both = new DerInputStream(choice).getSequence();
      if (both.length != 2 || both[0].tag.rawByte != (byte) 0x04) {
        throw new IOException("Could not read the ML-DSA private key. Expected values in the DER encoded sequence in the following format [ OctetString | OctetString ]");
      }
      seed = both[0].toByteArray();
    } else {
      // expandedKey
      return null;
    }

    if (seed.length != 32) {
      throw new IOException("Could not read the ML-DSA private key. Expected a [32] byte seed but found [" + seed.length + "] bytes.");
    }

    return seed;
  }

  /**
   * Return the raw ML-DSA public key as defined by FIPS 204 from an X.509 encoded ML-DSA public key.
   *
   * @param publicKey the ML-DSA public key
   * @return the raw public key bytes
   */
  public static byte[] getMLDSAPublicKeyBytes(PublicKey publicKey) throws IOException {
    String parameterSet = getMLDSAParameterSet(publicKey);
    if (parameterSet == null) {
      throw new IllegalArgumentException("Expected an ML-DSA public key but found [" + publicKey.getAlgorithm() + "]");
    }

    byte[] encoded = publicKey.getEncoded();
    if (encoded == null) {
      throw new IllegalArgumentException("The provided ML-DSA public key does not support encoding.");
    }

    // The BIT STRING value is prefixed by a single byte indicating the number of unused bits, this will always be 0.
    byte[] bitString = new DerInputStream(encoded).getSequence()[1].toByteArray();
    byte[] publicKeyBytes = Arrays.copyOfRange(bitString, 1, bitString.length);

    int expectedLength = getMLDSAPublicKeyLength(parameterSet);
    if (bitString[0] != 0 || publicKeyBytes.length != expectedLength) {
      throw new IllegalArgumentException("The provided ML-DSA public key is malformed. Expected a [" + expectedLength + "] byte public key for [" + parameterSet + "].");
    }

    return publicKeyBytes;
  }

  /**
   * @param parameterSet the ML-DSA parameter set, one of ML-DSA-44, ML-DSA-65 or ML-DSA-87
   * @return the length in bytes of the raw public key for the provided parameter set.
   */
  public static int getMLDSAPublicKeyLength(String parameterSet) {
    return switch (parameterSet) {
      case "ML-DSA-44" -> 1312;
      case "ML-DSA-65" -> 1952;
      case "ML-DSA-87" -> 2592;
      case null, default ->
          throw new IllegalArgumentException("You specified an unsupported ML-DSA parameter set. The parameter set [" + parameterSet + "]"
              + " is not supported. You must use ML-DSA-44, ML-DSA-65 or ML-DSA-87.");
    };
  }

  /**
   * @param parameterSet the ML-DSA parameter set, one of ML-DSA-44, ML-DSA-65 or ML-DSA-87
   * @return the length in bytes of a signature for the provided parameter set as defined by FIPS 204 Table 2.
   */
  public static int getMLDSASignatureLength(String parameterSet) {
    return switch (parameterSet) {
      case "ML-DSA-44" -> 2420;
      case "ML-DSA-65" -> 3309;
      case "ML-DSA-87" -> 4627;
      case null, default ->
          throw new IllegalArgumentException("You specified an unsupported ML-DSA parameter set. The parameter set [" + parameterSet + "]"
              + " is not supported. You must use ML-DSA-44, ML-DSA-65 or ML-DSA-87.");
    };
  }

  /**
   * @param key the key
   * @return true if the provided key is an ML-DSA key.
   */
  public static boolean isMLDSAKey(Key key) {
    // The JCA reports ML-DSA, other providers may report the parameter set such as ML-DSA-44
    return key != null && key.getAlgorithm() != null && key.getAlgorithm().toUpperCase(Locale.ROOT).startsWith("ML-DSA");
  }

  /**
   * Return the length of the key in bits.
   * <ul>
   *   <li>RSA: the length of the modulus.</li>
   *   <li>EC: the size of the curve, 256, 384 or 521.</li>
   *   <li>EdDSA: the parameter b from RFC 8032, which is the length of an encoded key, 256 for Ed25519 and 456 for Ed448.</li>
   *   <li>ML-DSA: the length of the raw public key as defined by FIPS 204. This is fixed by the parameter set, so a private key reports the
   *   same length as the public key of the same parameter set.</li>
   * </ul>
   *
   * @param key the key
   * @return the length in bits of the provided key.
   * @throws IllegalArgumentException if the key type is not supported or the ML-DSA parameter set cannot be determined.
   */
  public static int getKeyLength(Key key) {
    if (key instanceof ECKey) {
      int bytes;
      if (key instanceof ECPublicKey ecPublicKey) {
        bytes = ecPublicKey.getW().getAffineX().toByteArray().length;
      } else {
        ECPrivateKey ecPrivateKey = (ECPrivateKey) key;
        bytes = ecPrivateKey.getS().toByteArray().length;
      }

      if (bytes >= 63 && bytes <= 66) {
        return 521;
      }

      // If bytes is not a multiple of 8, add the difference to get to the next 8 byte boundary
      int mod = bytes % 8;
      // Adjust the length for a mod count of anything equal to or greater than 2.
      if (mod >= 2) {
        bytes = bytes + (8 - mod);
      }

      return ((bytes / 8) * 8) * 8;
    } else if (key instanceof RSAKey rsaKey) {
      return rsaKey.getModulus().bitLength();
    } else if (key instanceof EdECKey edECKey) {
      // Only recognizing Ed25519 and Ed448.
      String curve = edECKey.getParams().getName();
      if ("Ed25519".equals(curve)) {
        return 256;
      } else if ("Ed448".equals(curve)) {
        return 456;
      }
    } else if (isMLDSAKey(key)) {
      try {
        String parameterSet = getMLDSAParameterSet(key);
        if (parameterSet != null) {
          return getMLDSAPublicKeyLength(parameterSet) * 8;
        }
      } catch (IOException e) {
        throw new IllegalArgumentException("Unable to determine the ML-DSA parameter set of the key.", e);
      }
    }

    throw new IllegalArgumentException();
  }

  /**
   * Returns the seed for a single 32 byte request and refuses everything else, so that no other source of randomness can be
   * used by the key pair generator.
   */
  private static final class MLDSASeedRandomSpi extends SecureRandomSpi {
    private final byte[] seed;

    private int reads;

    private MLDSASeedRandomSpi(byte[] seed) {
      this.seed = seed.clone();
    }

    @Override
    protected byte[] engineGenerateSeed(int numBytes) {
      throw new IllegalStateException("Unable to derive the ML-DSA key pair from the seed. The provider requested [" + numBytes + "] seed bytes.");
    }

    @Override
    protected void engineNextBytes(byte[] bytes) {
      // The key generation consumes exactly one 32 byte seed. If the provider asks for anything else, the generated key
      // would not be derived from the seed, so fail rather than return the wrong key.
      if (reads > 0 || bytes.length != seed.length) {
        throw new IllegalStateException("Unable to derive the ML-DSA key pair from the seed. The provider requested an unexpected amount of random data.");
      }

      reads++;
      System.arraycopy(seed, 0, bytes, 0, seed.length);
    }

    @Override
    protected void engineSetSeed(byte[] seed) {
      throw new IllegalStateException("Unable to derive the ML-DSA key pair from the seed. The provider attempted to reseed the source of randomness.");
    }

    private void clear() {
      Arrays.fill(seed, (byte) 0);
    }
  }
}
