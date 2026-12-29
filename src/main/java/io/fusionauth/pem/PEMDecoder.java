/*
 * Copyright (c) 2018-2025, FusionAuth, All Rights Reserved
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

package io.fusionauth.pem;

import io.fusionauth.der.DerInputStream;
import io.fusionauth.der.DerOutputStream;
import io.fusionauth.der.DerValue;
import io.fusionauth.der.ObjectIdentifier;
import io.fusionauth.der.Tag;
import io.fusionauth.jwt.domain.KeyType;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidAlgorithmParameterException;
import java.security.InvalidKeyException;
import java.security.InvalidParameterException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.spec.EncodedKeySpec;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

import static io.fusionauth.pem.domain.PEM.EC_PRIVATE_KEY_PREFIX;
import static io.fusionauth.pem.domain.PEM.EC_PRIVATE_KEY_SUFFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_1_PRIVATE_KEY_PREFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_1_PRIVATE_KEY_SUFFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_1_PUBLIC_KEY_PREFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_1_PUBLIC_KEY_SUFFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_8_PRIVATE_KEY_PREFIX;
import static io.fusionauth.pem.domain.PEM.PKCS_8_PRIVATE_KEY_SUFFIX;
import static io.fusionauth.pem.domain.PEM.X509_CERTIFICATE_PREFIX;
import static io.fusionauth.pem.domain.PEM.X509_CERTIFICATE_SUFFIX;
import static io.fusionauth.pem.domain.PEM.X509_PUBLIC_KEY_PREFIX;
import static io.fusionauth.pem.domain.PEM.X509_PUBLIC_KEY_SUFFIX;

/**
 * @author Daniel DeGroff
 */
public class PEMDecoder {
  private static final byte[] EC_ENCRYPTION_OID = new byte[]{(byte) 0x2A, (byte) 0x86, (byte) 0x48, (byte) 0xCE, (byte) 0x3D, (byte) 0x02, (byte) 0x01};

  /**
   * Decode a PEM and extract the public or private keys. If the encoded private key contains the public key, the returned
   * PEM object will contain both keys.
   *
   * @param path the path to the encoded PEM file
   * @return a PEM object containing a public or private key, or both
   */
  public PEM decode(Path path) {
    Objects.requireNonNull(path);

    try {
      return decode(Files.readAllBytes(path));
    } catch (IOException e) {
      throw new PEMDecoderException("Unable to read the file from path [" + path.toAbsolutePath() + "]", e);
    }
  }

  /**
   * Decode a PEM and extract the public or private keys. If the encoded private key contains the public key, the returned
   * PEM object will contain both keys.
   *
   * @param bytes the byte array of the encoded PEM file
   * @return a PEM object containing a public or private key, or both
   */
  public PEM decode(byte[] bytes) {
    Objects.requireNonNull(bytes);
    return decode(new String(bytes));
  }

  /**
   * Decode a PEM and extract the public or private keys. If the encoded private key contains the public key, the returned
   * PEM object will contain both keys.
   *
   * @param encodedKey the string representation the encoded PEM
   * @return a PEM object containing a public or private key, or both
   */
  public PEM decode(String encodedKey) {
    Objects.requireNonNull(encodedKey);

    try {
      if (encodedKey.contains(PKCS_1_PUBLIC_KEY_PREFIX)) {
        return decode_PKCS_1_Public(encodedKey);
      } else if (encodedKey.contains(X509_PUBLIC_KEY_PREFIX)) {
        return decode_X_509(encodedKey);
      } else if (encodedKey.contains(X509_CERTIFICATE_PREFIX)) {
        return new PEM(CertificateFactory.getInstance("X.509").generateCertificate(
            new ByteArrayInputStream(getKeyBytes(encodedKey, X509_CERTIFICATE_PREFIX, X509_CERTIFICATE_SUFFIX))));
      } else if (encodedKey.contains(PKCS_1_PRIVATE_KEY_PREFIX)) {
        return decode_PKCS_1_Private(encodedKey);
      } else if (encodedKey.contains(PKCS_8_PRIVATE_KEY_PREFIX)) {
        return decode_PKCS_8(encodedKey);
      } else if (encodedKey.contains(EC_PRIVATE_KEY_SUFFIX)) {
        return decode_EC_privateKey(encodedKey);
      } else {
        throw new PEMDecoderException(new InvalidParameterException("Unexpected PEM Format"));
      }
    } catch (CertificateException | InvalidAlgorithmParameterException | InvalidKeyException | InvalidKeySpecException |
             IOException | NoSuchAlgorithmException e) {
      throw new PEMDecoderException(e);
    }
  }

  private PEM decode_EC_privateKey(String encodedKey) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    byte[] bytes = getKeyBytes(encodedKey, EC_PRIVATE_KEY_PREFIX, EC_PRIVATE_KEY_SUFFIX);
    DerValue[] sequence = new DerInputStream(bytes).getSequence();
    BigInteger version = sequence[0].getBigInteger();

    // Expecting this EC private key to be version 1, it is not encapsulated in a PKCS#8 container
    if (!version.equals(BigInteger.valueOf(1))) {
      throw new PEMDecoderException("Expected version [1] but found version of [" + version + "]");
    }

    // This is an EC private key, encapsulate it in a PKCS#8 format to be compatible with the Java Key Factory
    //
    // EC Private key
    // ------------------------------------------------------
    // PrivateKeyInfo ::= SEQUENCE {
    //   version         Version,
    //   PrivateKey      OCTET STRING
    //   [0] parameters  Context Specific
    //     curve           OBJECT IDENTIFIER
    //   [1] publicKey   Context Specific
    //                     BIT STRING
    // }
    //

    // Convert it to:
    //
    // DER Encoded PKCS#8  - version 0
    // ------------------------------------------------------
    // PrivateKeyInfo ::= SEQUENCE {
    //   version         Version,
    //   algorithm       AlgorithmIdentifier,
    //   PrivateKey      OCTET STRING
    // }
    //
    // AlgorithmIdentifier ::= SEQUENCE {
    //   algorithm       OBJECT IDENTIFIER,
    //   parameters      ANY DEFINED BY algorithm OPTIONAL
    // }

    if (sequence.length == 2) {
      // This is an EC encoded key w/out the context specific values [0] or [1] - this means we don't
      // have enough information to build a PKCS#8 key.
      throw new PEMDecoderException("Unable to decode the provided PEM, the EC private key does not contain the"
          + " curve identifier necessary to convert to a PKCS#8 format before building a private key");
    }

    ObjectIdentifier curveOID = sequence[2].getOID();
    DerOutputStream pkcs_8 = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.valueOf(0))) // Always version 0
            .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
                .writeValue(new DerValue(Tag.ObjectIdentifier, EC_ENCRYPTION_OID))
                .writeValue(new DerValue(Tag.ObjectIdentifier, curveOID.value))))
            .writeValue(new DerValue(Tag.OctetString, bytes))));

    ECPrivateKey privateKey = (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs_8.toByteArray()));

    // Extract the public key from the PEM
    DerValue bitString = new DerInputStream(sequence[3]).readDerValue();
    PublicKey publicKey = getPublicKeyFromPrivateEC(bitString, privateKey);

    // The publicKey may be null if it was not found in the private key
    return new PEM(privateKey, publicKey);
  }

  private PEM decode_PKCS_1_Private(String encodedKey) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    byte[] bytes = getKeyBytes(encodedKey, PKCS_1_PRIVATE_KEY_PREFIX, PKCS_1_PRIVATE_KEY_SUFFIX);
    DerValue[] sequence = new DerInputStream(bytes).getSequence();

    // DER Encoded PKCS#1 structure
    // https://tools.ietf.org/html/rfc3447#appendix-A.1
    // ------------------------------------------------------
    // RSAPrivateKey ::= SEQUENCE {
    //   version           Version,
    //   modulus           INTEGER,  -- n
    //   publicExponent    INTEGER,  -- e
    //   privateExponent   INTEGER,  -- d
    //   prime1            INTEGER,  -- p
    //   prime2            INTEGER,  -- q
    //   exponent1         INTEGER,  -- d mod (p-1)
    //   exponent2         INTEGER,  -- d mod (q-1)
    //   coefficient       INTEGER,  -- (inverse of q) mod p
    //   otherPrimeInfos   OtherPrimeInfos OPTIONAL
    // }

    if (sequence.length < 9) {
      throw new PEMDecoderException(
          new InvalidKeyException("Could not build a PKCS#1 private key. Expected at least 9 values in the DER encoded sequence."));
    }

    // Ignoring the version value in the sequence
    BigInteger n = sequence[1].getBigInteger();
    BigInteger e = sequence[2].getBigInteger();
    BigInteger d = sequence[3].getBigInteger();
    BigInteger p = sequence[4].getBigInteger();
    BigInteger q = sequence[5].getBigInteger();
    BigInteger d_mod_p1 = sequence[6].getBigInteger();
    BigInteger d_mod_q1 = sequence[7].getBigInteger();
    BigInteger mod_p = sequence[8].getBigInteger();

    PrivateKey privateKey = KeyFactory.getInstance("RSA").generatePrivate(new RSAPrivateCrtKeySpec(n, e, d, p, q, d_mod_p1, d_mod_q1, mod_p));
    PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(n, e));

    return new PEM(privateKey, publicKey);
  }

  private PEM decode_PKCS_1_Public(String encodedKey) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException, InvalidKeyException {
    byte[] bytes = getKeyBytes(encodedKey, PKCS_1_PUBLIC_KEY_PREFIX, PKCS_1_PUBLIC_KEY_SUFFIX);
    DerValue[] sequence = new DerInputStream(bytes).getSequence();

    // DER Encoded PKCS#1 structure
    // ------------------------------------------------------
    // RSAPublicKey ::= SEQUENCE {
    //   modulus           INTEGER,  -- n
    //   publicExponent    INTEGER   -- e
    // }

    if (sequence.length != 2 || !sequence[0].tag.is(Tag.Integer) || !sequence[1].tag.is(Tag.Integer)) {
      // Expect the following format : [ Integer | Integer ]
      throw new InvalidKeyException("Could not build this PKCS#1 public key. Expecting values in the DER encoded sequence in the following format [ Integer | Integer ]");
    }

    BigInteger modulus = sequence[0].getBigInteger();
    BigInteger publicExponent = sequence[1].getBigInteger();
    return new PEM(KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, publicExponent)));
  }

  private PEM decode_PKCS_8(String encodedKey) throws NoSuchAlgorithmException, IOException, InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException {
    byte[] bytes = getKeyBytes(encodedKey, PKCS_8_PRIVATE_KEY_PREFIX, PKCS_8_PRIVATE_KEY_SUFFIX);
    DerInputStream pkcs_8 = new DerInputStream(bytes);
    DerValue[] sequence = pkcs_8.getSequence();

    // DER Encoded PKCS#8
    // ------------------------------------------------------
    // PrivateKeyInfo ::= SEQUENCE {
    //   version         Version,
    //   algorithm       AlgorithmIdentifier,
    //   PrivateKey      OCTET STRING
    // }
    //
    // AlgorithmIdentifier ::= SEQUENCE {
    //   algorithm       OBJECT IDENTIFIER,
    //   parameters      ANY DEFINED BY algorithm OPTIONAL
    // }

    // EC and RSA will be length 3, EdDSA will be 4 or 5
    if (sequence.length < 3 || !sequence[0].tag.is(Tag.Integer) || !sequence[1].tag.is(Tag.Sequence) || !sequence[2].tag.is(Tag.OctetString)) {
      // Expect the following format : [ Integer | Sequence | OctetString ]
      throw new InvalidKeyException("Could not decode the private key. Expecting values in the DER encoded sequence in the following format [ Integer | Sequence | OctetString ] or [ Integer | Sequence | OctetString | Attributes ]");
    }

    DerInputStream algorithmIdentifierStream = new DerInputStream(sequence[1].toByteArray());
    ObjectIdentifier algorithmOID = algorithmIdentifierStream.getOID();
    KeyType type = KeyType.getKeyTypeFromOid(algorithmOID.decode());
    if (type == null) {
      throw new InvalidKeyException("Could not decode the private key. Expected an EC, ED, ML-DSA or RSA key type but found OID [" + algorithmOID.decode() + "] and was unable to match that to a supported algorithm.");
    }

    // ML-DSA private keys may be encoded using a seed which is not supported by all providers, decode these separately.
    if (type == KeyType.AKP) {
      requireStrictMLDSAEncoding(pkcs_8, algorithmIdentifierStream, "private");
      requireMLDSAOneAsymmetricKey(sequence);
      return decode_ML_DSA_PKCS_8(bytes, algorithmOID, sequence[2]);
    }

    PrivateKey privateKey = KeyFactory.getInstance(type.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(bytes));

    // Attempt to extract the public key if available
    if (privateKey instanceof ECPrivateKey) {
      DerValue[] privateKeySequence = new DerInputStream(sequence[2]).getSequence();
      if (privateKeySequence.length == 3 && privateKeySequence[2].tag.rawByte == (byte) 0xA1) {
        DerValue bitString = new DerInputStream(privateKeySequence[2]).readDerValue();
        PublicKey publicKey = getPublicKeyFromPrivateEC(bitString, (ECPrivateKey) privateKey);
        return new PEM(privateKey, publicKey);
      } else {
        // The private key did not contain the public key
        return new PEM(privateKey);
      }
    } else if (privateKey instanceof RSAPrivateCrtKey) {
      BigInteger modulus = ((RSAPrivateCrtKey) privateKey).getModulus();
      BigInteger publicExponent = ((RSAPrivateCrtKey) privateKey).getPublicExponent();
      PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, publicExponent));
      return new PEM(privateKey, publicKey);
    } else if (privateKey instanceof EdECPrivateKey edECPrivateKey) {

      byte[] algorithmIdentifier = sequence[1].toByteArray();
      byte[] publicKeyBytes;
      byte[] derEncodedPublicKey;
      if (sequence.length >= 4) {
        int index = sequence.length - 1;
        publicKeyBytes = sequence[index].toByteArray();
        derEncodedPublicKey = derEncodePublicKey(algorithmIdentifier, publicKeyBytes);
      } else {
        // The private key did not contain the public key. The public key can be derived from the privat key.
        String curve = KeyUtils.getCurveName(privateKey);
        publicKeyBytes = KeyUtils.deriveEdDSAPublicKeyFromPrivate(edECPrivateKey.getBytes().orElseThrow(), curve);

        byte[] bitStringKeyBytes = new byte[publicKeyBytes.length + 1];
        bitStringKeyBytes[0] = 0x0;
        System.arraycopy(publicKeyBytes, 0, bitStringKeyBytes, 1, publicKeyBytes.length);
        derEncodedPublicKey = new DerOutputStream()
            .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
                .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier))
                .writeValue(new DerValue(Tag.BitString, bitStringKeyBytes))))
            .toByteArray();
      }

      PublicKey publicKey = KeyFactory.getInstance(edECPrivateKey.getAlgorithm())
          .generatePublic(new X509EncodedKeySpec(derEncodedPublicKey, edECPrivateKey.getAlgorithm()));
      return new PEM(privateKey, publicKey);
    }

    return new PEM(privateKey);
  }

  private PEM decode_ML_DSA_PKCS_8(byte[] pkcs_8, ObjectIdentifier algorithmOID, DerValue privateKeyOctetString) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException, InvalidKeyException, InvalidAlgorithmParameterException {
    String parameterSet = KeyUtils.getMLDSAParameterSetFromOID(algorithmOID.decode());

    // The ML-DSA private key is one of three formats as described by RFC 9881 Section 6.
    // ------------------------------------------------------
    // ML-DSA-PrivateKey ::= CHOICE {
    //   seed        [0] OCTET STRING (SIZE (32)),
    //   expandedKey OCTET STRING,
    //   both        SEQUENCE {
    //                 seed        OCTET STRING (SIZE (32)),
    //                 expandedKey OCTET STRING
    //               }
    // }
    //
    // The CHOICE alternatives differ by the complete tag byte, so compare the raw tag rather than only the tag number. The
    // optional publicKey of a version 2 OneAsymmetricKey is ignored, the public key is always derived from the seed.
    byte[] encoded = privateKeyOctetString.toByteArray();
    DerInputStream choice = new DerInputStream(encoded);
    DerValue value = choice.readDerValue();
    if (choice.data.available() != 0) {
      throw new InvalidKeyException("Could not decode the ML-DSA private key. Unexpected data found after the private key.");
    }

    if (value.tag.rawByte == (byte) 0x80) {
      // seed
      java.security.KeyPair keyPair = KeyUtils.deriveMLDSAKeyPairFromSeed(value.toByteArray(), parameterSet);
      return new PEM(keyPair.getPrivate(), keyPair.getPublic());
    } else if (value.tag.rawByte == (byte) 0x04) {
      // expandedKey - the public key cannot be easily derived from the expanded private key.
      return new PEM(generateExpandedMLDSAPrivateKey(algorithmOID, value.toByteArray()));
    } else if (value.tag.rawByte == (byte) 0x30) {
      // both
      DerValue[] both = new DerInputStream(encoded).getSequence();
      if (both.length != 2 || both[0].tag.rawByte != (byte) 0x04 || both[1].tag.rawByte != (byte) 0x04) {
        throw new InvalidKeyException("Could not decode the ML-DSA private key. Expected values in the DER encoded sequence in the following format [ OctetString | OctetString ]");
      }

      java.security.KeyPair keyPair = KeyUtils.deriveMLDSAKeyPairFromSeed(both[0].toByteArray(), parameterSet);

      // RFC 9881 Section 8.1 - ensure the seed and the expanded key are consistent by comparing the complete expanded key with
      // the expansion of the seed. Every field must match, a signature check alone would not detect a modified K value.
      byte[] expected = getMLDSAExpandedPrivateKey(keyPair.getPrivate(), parameterSet);
      if (expected != null) {
        if (!MessageDigest.isEqual(expected, both[1].toByteArray())) {
          throw new InvalidKeyException("Could not decode the ML-DSA private key. The seed and the expanded private key are not consistent.");
        }
      } else {
        // The provider does not expose the expanded key derived from the seed, as of Java 25.0.5 the JDK only retains the seed.
        // These providers support the both format, and verify the seed and expanded key are consistent when building the key.
        try {
          KeyFactory.getInstance(KeyType.AKP.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(pkcs_8));
        } catch (InvalidKeySpecException e) {
          throw new InvalidKeyException("Could not decode the ML-DSA private key. Unable to verify the seed and the expanded private key are consistent.", e);
        }
      }

      return new PEM(keyPair.getPrivate(), keyPair.getPublic());
    }

    throw new InvalidKeyException("Could not decode the ML-DSA private key. Expected the private key to be encoded as a seed, an expanded key, or both.");
  }

  private byte[] getMLDSAExpandedPrivateKey(PrivateKey privateKey, String parameterSet) throws IOException, NoSuchAlgorithmException, InvalidKeyException {
    int expectedLength = switch (parameterSet) {
      case "ML-DSA-44" -> 2560;
      case "ML-DSA-65" -> 4032;
      case "ML-DSA-87" -> 4896;
      default -> throw new InvalidKeyException("Unexpected ML-DSA parameter set [" + parameterSet + "]");
    };

    // The PKCS #8 format of the derived key depends on the provider, and on the jdk.mldsa.pkcs8.encoding security property in
    // the JDK, which defaults to the seed format as of Java 25.0.5. Prior to Java 25.0.5 the raw key is the expanded key.
    try {
      byte[] raw = KeyFactory.getInstance(KeyType.AKP.getAlgorithm()).getKeySpec(privateKey, EncodedKeySpec.class).getEncoded();
      if (raw != null && raw.length == expectedLength) {
        return raw;
      }
    } catch (InvalidKeySpecException ignore) {
      // Fall back to the PKCS #8 encoding
    }

    // Otherwise the PKCS #8 encoding must contain the expanded key, either as the expandedKey or the both format
    DerValue[] sequence = new DerInputStream(privateKey.getEncoded()).getSequence();
    if (sequence.length >= 3 && sequence[2].tag.is(Tag.OctetString)) {
      byte[] encoded = sequence[2].toByteArray();
      DerValue value = new DerInputStream(encoded).readDerValue();
      byte[] expanded = null;
      if (value.tag.is(Tag.OctetString)) {
        expanded = value.toByteArray();
      } else if (value.tag.is(Tag.Sequence)) {
        DerValue[] both = new DerInputStream(encoded).getSequence();
        if (both.length == 2 && both[1].tag.is(Tag.OctetString)) {
          expanded = both[1].toByteArray();
        }
      }

      if (expanded != null && expanded.length == expectedLength) {
        return expanded;
      }
    }

    // The provider only retains the seed
    return null;
  }

  private PrivateKey generateExpandedMLDSAPrivateKey(ObjectIdentifier algorithmOID, byte[] expandedKey) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
    // Build a PKCS#8 private key using the expandedKey format
    byte[] pkcs_8 = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.valueOf(0))) // Always version 0
            .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
                .writeValue(new DerValue(Tag.ObjectIdentifier, algorithmOID.value))))
            .writeValue(new DerValue(Tag.OctetString, new DerOutputStream()
                .writeValue(new DerValue(Tag.OctetString, expandedKey))))))
        .toByteArray();

    return KeyFactory.getInstance(KeyType.AKP.getAlgorithm()).generatePrivate(new PKCS8EncodedKeySpec(pkcs_8));
  }

  private PEM decode_X_509(String encodedKey) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException, InvalidKeyException {
    byte[] bytes = getKeyBytes(encodedKey, X509_PUBLIC_KEY_PREFIX, X509_PUBLIC_KEY_SUFFIX);
    DerInputStream x509 = new DerInputStream(bytes);
    DerValue[] sequence = x509.getSequence();

    // DER Encoded Public Key Format SubjectPublicKeyInfo
    // ------------------------------------------------------
    // SubjectPublicKeyInfo ::= SEQUENCE {
    //   algorithm         AlgorithmIdentifier,
    //   subjectPublicKey  BIT STRING
    // }
    //
    // AlgorithmIdentifier ::= SEQUENCE {
    //   algorithm       OBJECT IDENTIFIER,
    //   parameters      ANY DEFINED BY algorithm OPTIONAL
    // }

    if (sequence.length != 2 || !sequence[0].tag.is(Tag.Sequence) || !sequence[1].tag.is(Tag.BitString)) {
      // Expect the following format : [ Sequence | BitString ]
      throw new InvalidKeyException("Could not decode the X.509 public key. Expected values in the DER encoded sequence in the following format [ Sequence | BitString ]");
    }

    DerInputStream der = new DerInputStream(sequence[0].toByteArray());
    ObjectIdentifier algorithmOID = der.getOID();

    KeyType type = KeyType.getKeyTypeFromOid(algorithmOID.decode());
    if (type == null) {
      throw new InvalidKeyException("Could not decode the X.509 public key. Expected at 2 values in the DER encoded sequence but found [" + sequence.length + "]");
    }

    if (type == KeyType.AKP) {
      requireStrictMLDSAEncoding(x509, der, "public");
    }

    PublicKey publicKey = KeyFactory.getInstance(type.getAlgorithm()).generatePublic(new X509EncodedKeySpec(bytes));
    if (type == KeyType.AKP) {
      // The JDK accepts a BIT STRING with unused bits, the public key must be whole bytes of the length for the parameter set.
      try {
        KeyUtils.getMLDSAPublicKeyBytes(publicKey);
      } catch (IllegalArgumentException e) {
        throw new InvalidKeyException("Could not decode the X.509 public key. " + e.getMessage(), e);
      }
    }

    return new PEM(publicKey);
  }

  /**
   * The ML-DSA private key is decoded without the provider's PKCS #8 validation, so validate the OneAsymmetricKey structure
   * defined by RFC 5958. The version must be v1 or v2, and v2 is required when the public key is present.
   * <pre>
   * OneAsymmetricKey ::= SEQUENCE {
   *   version                   Version,               -- v1 (0) or v2 (1)
   *   privateKeyAlgorithm       PrivateKeyAlgorithmIdentifier,
   *   privateKey                PrivateKey,
   *   attributes            [0] Attributes OPTIONAL,
   *   ...,
   *   [[2: publicKey        [1] PublicKey OPTIONAL ]],
   *   ...
   * }
   * </pre>
   *
   * @param sequence the values of the OneAsymmetricKey sequence
   */
  private void requireMLDSAOneAsymmetricKey(DerValue[] sequence) throws InvalidKeyException {
    // The version is a DER encoded INTEGER, which is a single byte for both v1 and v2
    byte[] version = sequence[0].toByteArray();
    if (version.length != 1 || (version[0] != 0 && version[0] != 1)) {
      throw new InvalidKeyException("Could not decode the ML-DSA private key. Expected the version to be v1 (0) or v2 (1).");
    }

    int index = 3;
    if (index < sequence.length && sequence[index].tag.rawByte == (byte) 0xA0) {
      // attributes
      index++;
    }

    boolean hasPublicKey = false;
    if (index < sequence.length && sequence[index].tag.rawByte == (byte) 0x81) {
      // publicKey, this is ignored because the public key is derived from the seed
      hasPublicKey = true;
      index++;
    }

    if (index != sequence.length) {
      throw new InvalidKeyException("Could not decode the ML-DSA private key. Unexpected values found in the DER encoded sequence after the private key.");
    }

    if (hasPublicKey && version[0] != 1) {
      throw new InvalidKeyException("Could not decode the ML-DSA private key. Expected the version to be v2 (1) because the public key is present.");
    }
  }

  /**
   * RFC 9881 Section 2 requires the parameters of the ML-DSA AlgorithmIdentifier to be absent, the JDK also accepts NULL.
   * Additionally, ensure there is no data following the DER encoded key.
   *
   * @param key                 the DER encoded key, positioned after the outer sequence
   * @param algorithmIdentifier the AlgorithmIdentifier, positioned after the algorithm OID
   * @param keyType             the type of key, public or private, used in the exception message
   */
  private void requireStrictMLDSAEncoding(DerInputStream key, DerInputStream algorithmIdentifier, String keyType) throws InvalidKeyException {
    if (algorithmIdentifier.data.available() != 0) {
      throw new InvalidKeyException("Could not decode the ML-DSA " + keyType + " key. The parameters of the AlgorithmIdentifier must be absent.");
    }

    if (key.data.available() != 0) {
      throw new InvalidKeyException("Could not decode the ML-DSA " + keyType + " key. Unexpected data found after the DER encoded key.");
    }
  }

  private byte[] getKeyBytes(String key, String keyPrefix, String keySuffix) {
    int startIndex = key.indexOf(keyPrefix);
    int endIndex = key.indexOf(keySuffix);

    String base64 = key.substring(startIndex + keyPrefix.length(), endIndex).replaceAll("\\s+", "");
    return Base64.getDecoder().decode(base64);
  }

  private byte[] getEncodedPublicKeyFromPrivate(byte[] bitString, byte[] encodedKey) throws IOException {
    DerValue[] sequence = new DerInputStream(encodedKey).getSequence();
    return derEncodePublicKey(sequence[1].toByteArray(), bitString);
  }

  private byte[] derEncodePublicKey(byte[] algorithmIdentifier, byte[] publicKeyBytes) throws IOException {
    // Build an X.509 DER encoded byte array from the provided byte[]
    //
    // SubjectPublicKeyInfo ::= SEQUENCE {
    //   algorithm         AlgorithmIdentifier,
    //   subjectPublicKey  BIT STRING
    // }
    return new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier))
            .writeValue(new DerValue(Tag.BitString, publicKeyBytes))))
        .toByteArray();
  }

  private PublicKey getPublicKeyFromPrivateEC(DerValue bitString, ECPrivateKey privateKey) throws InvalidKeySpecException, IOException, NoSuchAlgorithmException {
    // Build an X.509 DER encoded byte array from the provided bitString
    //
    // SubjectPublicKeyInfo ::= SEQUENCE {
    //   algorithm         AlgorithmIdentifier,
    //   subjectPublicKey  BIT STRING
    // }
    byte[] encodedPublicKey = getEncodedPublicKeyFromPrivate(bitString.toByteArray(), privateKey.getEncoded());
    return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encodedPublicKey));
  }
}
