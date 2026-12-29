/*
 * Copyright (c) 2018-2020, FusionAuth, All Rights Reserved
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

package io.fusionauth.jwks;

import io.fusionauth.jwks.domain.JSONWebKey;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.jwt.domain.KeyType;
import io.fusionauth.pem.PEMEncoder;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.KeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

import static io.fusionauth.jwks.JWKUtils.base64DecodeUint;

/**
 * @author Daniel DeGroff
 */
public class JSONWebKeyParser {
  /**
   * Parse a JSON Web Key and extract the public key.
   *
   * @param key the JSON web key
   * @return the public key
   */
  public PublicKey parse(JSONWebKey key) {
    Objects.requireNonNull(key);

    try {
      // RSA Public key
      if (key.kty == KeyType.RSA) {
        BigInteger modulus = base64DecodeUint(key.n);
        BigInteger publicExponent = base64DecodeUint(key.e);
        PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(new RSAPublicKeySpec(modulus, publicExponent));

        // If the x5c is non-null, verify the public key
        if (key.x5c != null && key.x5c.size() > 0) {
          verifyX5cRSA(key, modulus, publicExponent);
        }

        return publicKey;
      } else if (key.kty == KeyType.EC) {
        // EC Public key
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        switch (key.crv) {
          case "P-256":
            parameters.init(new ECGenParameterSpec("secp256r1"));
            break;
          case "P-384":
            parameters.init(new ECGenParameterSpec("secp384r1"));
            break;
          case "P-521":
            parameters.init(new ECGenParameterSpec("secp521r1"));
            break;
          default:
            throw new UnsupportedOperationException("Unsupported EC algorithm. Support algorithms include P-256, P-384 and P-521.");
        }

        ECParameterSpec ecParameterSpec = parameters.getParameterSpec(ECParameterSpec.class);
        BigInteger xCoordinate = base64DecodeUint(key.x);
        BigInteger yCoordinate = base64DecodeUint(key.y);
        ECPoint ecPoint = new ECPoint(xCoordinate, yCoordinate);
        PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(ecPoint, ecParameterSpec));

        // If the x5x is non-null, verify the public key
        if (key.x5c != null && key.x5c.size() > 0) {
          verifyX5cEC(key, xCoordinate, yCoordinate);
        }

        return publicKey;
      } else if (key.kty == KeyType.OKP) {
        if (!"Ed25519".equals(key.crv) && !"Ed448".equals(key.crv)) {
          throw new UnsupportedOperationException("Only a Ed25519 or Ed448 OKP JSON Web key may be parsed.");
        }

        byte[] bytes = Base64.getUrlDecoder().decode(key.x);
        reverseArray(bytes);

        int lastBit = bytes[0] & 0xFF;
        boolean xOdd = (lastBit & 0b1000_0000) == 0b1000_0000;
        bytes[0] = (byte) (lastBit & Byte.MAX_VALUE);
        BigInteger y = new BigInteger(1, bytes);

        KeySpec keySpec = new EdECPublicKeySpec(new NamedParameterSpec(key.crv), new EdECPoint(xOdd, y));
        return KeyFactory.getInstance(key.crv).generatePublic(keySpec);
      } else if (key.kty == KeyType.AKP) {
        // The alg is required for an AKP key per RFC 9964, and identifies the ML-DSA parameter set.
        if (key.alg != Algorithm.ML_DSA_44 && key.alg != Algorithm.ML_DSA_65 && key.alg != Algorithm.ML_DSA_87) {
          throw new UnsupportedOperationException("Only an ML-DSA-44, ML-DSA-65 or ML-DSA-87 AKP JSON Web key may be parsed.");
        }

        if (key.pub == null) {
          throw new JSONWebKeyParserException("The AKP JSON Web key is missing the required [pub] parameter.");
        }

        byte[] publicKeyBytes = Base64.getUrlDecoder().decode(key.pub);
        int expectedLength = KeyUtils.getMLDSAPublicKeyLength(key.alg.getName());
        if (publicKeyBytes.length != expectedLength) {
          throw new JSONWebKeyParserException("Expected the [pub] parameter to contain a [" + expectedLength + "] byte public key for [" + key.alg.getName() + "] but found [" + publicKeyBytes.length + "] bytes.");
        }

        PublicKey publicKey = KeyUtils.buildMLDSAPublicKey(publicKeyBytes, key.alg.getName());

        // RFC 9964 Section 4 and 7.3 - the priv is the 32 byte seed and the length must be checked. It must also derive the pub.
        if (key.priv != null) {
          verifyAKPSeed(key, publicKeyBytes);
        }

        // If the x5c is non-null, verify the public key
        if (key.x5c != null && !key.x5c.isEmpty()) {
          verifyX5cAKP(key, publicKeyBytes);
        }

        return publicKey;
      }
    } catch (JSONWebKeyParserException e) {
      throw e;
    } catch (Exception e) {
      throw new JSONWebKeyParserException("Failed to parse the provided JSON Web Key", e);
    }

    throw new UnsupportedOperationException("Only RSA, EC, OKP or AKP JSON Web Keys may be parsed.");
  }

  /**
   * Examine JSON Web Key return true if it contains parameters used in private keys.
   * Parameters used to construct public keys are not considered. Does not
   * validate that a private key can be reconstructed from the parameters, so does less work
   * than parsePrivate().
   * <p>
   * An example use case is DPoP proof validation that does not allow private keys to be used in
   * JWT headers.
   *
   * @param key the JSON web key
   * @return true if the key contains private key parameters given a key's kty
   * Otherwise false.
   * @throws JSONWebKeyParserException for unsupported key types
   */
  public boolean containsPrivateKeyParams(JSONWebKey key) throws JSONWebKeyParserException{
    Objects.requireNonNull(key);

    if (key.kty == KeyType.RSA) {
      // RSA public key only has n, e
      if (key.p != null || key.q != null || key.d != null || key.dp != null || key.dq != null || key.qi != null) {
        return true;
      } else {
        return false;
      }
    } else if (key.kty == KeyType.EC) {
      // EC Public key only has crv, x, y
      if (key.d != null) {
        return true;
      } else {
        return false;
      }
    } else if (key.kty == KeyType.OKP) {
      // EdDSA Public keys have crv and x
      if (key.d != null) {
        return true;
      } else {
        return false;
      }
    } else if (key.kty == KeyType.AKP) {
      // ML-DSA Public keys have alg and pub
      return key.priv != null;
    }

    throw new UnsupportedOperationException("Only RSA, EC, OKP or AKP JSON Web Keys may be parsed.");
  }

  private void verifyX5cEC(JSONWebKey key, BigInteger expectedXCoordinate, BigInteger expectedYCoordinate) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c.get(0);
    String pem = new PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;
    if (!(actual instanceof ECPublicKey ecPublicKey)) {
      throw new JSONWebKeyParserException("The public key found in the [x5c] property does not match the expected key type specified by the [kty] property.");
    }

    ECPoint point = ecPublicKey.getW();

    if (!point.getAffineX().equals(expectedXCoordinate)) {
      throw new JSONWebKeyParserException("Expected an x coordinate value of [" + expectedXCoordinate + "] but found [" + point.getAffineX() + "].  The certificate found in [x5c] does not match the [x] coordinate property.");
    }

    //noinspection SuspiciousNameCombination
    if (!point.getAffineY().equals(expectedYCoordinate)) {
      throw new JSONWebKeyParserException("Expected a y coordinate value of [" + expectedYCoordinate + "] but found [" + point.getAffineY() + "].  The certificate found in [x5c] does not match the [y] coordinate property.");
    }
  }

  private void verifyAKPSeed(JSONWebKey key, byte[] expectedPublicKey) throws Exception {
    byte[] seed = Base64.getUrlDecoder().decode(key.priv);
    try {
      if (seed.length != 32) {
        throw new JSONWebKeyParserException("Expected the [priv] parameter to contain the [32] byte seed for [" + key.alg.getName() + "] but found [" + seed.length + "] bytes.");
      }

      PublicKey derived = KeyUtils.deriveMLDSAKeyPairFromSeed(seed, key.alg.getName()).getPublic();
      if (!MessageDigest.isEqual(KeyUtils.getMLDSAPublicKeyBytes(derived), expectedPublicKey)) {
        throw new JSONWebKeyParserException("The [priv] parameter does not match the [pub] parameter of the AKP JSON Web key.");
      }
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
  }

  private void verifyX5cAKP(JSONWebKey key, byte[] expectedPublicKey) throws Exception {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c.get(0);
    String pem = new PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;
    if (!KeyUtils.isMLDSAKey(actual) || !key.alg.getName().equals(KeyUtils.getMLDSAParameterSet(actual))) {
      throw new JSONWebKeyParserException("The public key found in the [x5c] property does not match the expected key type specified by the [kty] and [alg] properties.");
    }

    if (!Arrays.equals(KeyUtils.getMLDSAPublicKeyBytes(actual), expectedPublicKey)) {
      throw new JSONWebKeyParserException("The certificate found in [x5c] does not match the [pub] property.");
    }
  }

  private void reverseArray(byte[] arr) {
    int i = 0;
    int j = arr.length - 1;

    while (i < j) {
      byte tmp = arr[i];
      arr[i] = arr[j];
      arr[j] = tmp;
      i++;
      j--;
    }
  }

  private void verifyX5cRSA(JSONWebKey key, BigInteger expectedModulus, BigInteger expectedPublicExponent) {
    // The first key in this array MUST contain the public key.
    // >  https://tools.ietf.org/html/rfc7517#section-4.7
    String encodedCertificate = key.x5c.get(0);
    String pem = new PEMEncoder().parseEncodedCertificate(encodedCertificate);
    PublicKey actual = PEM.decode(pem).publicKey;

    if (!(actual instanceof RSAPublicKey rsaPublicKey)) {
      throw new JSONWebKeyParserException("The public key found in the [x5c] property does not match the expected key type specified by the [kty] property.");
    }

    if (!rsaPublicKey.getModulus().equals(expectedModulus)) {
      throw new JSONWebKeyParserException("Expected a modulus value of [" + expectedModulus + "] but found [" + rsaPublicKey.getModulus() + "].  The certificate found in [x5c] does not match the [n] property.");
    }

    if (!rsaPublicKey.getPublicExponent().equals(expectedPublicExponent)) {
      throw new JSONWebKeyParserException("Expected a public exponent value of [" + expectedPublicExponent + "] but found [" + rsaPublicKey.getPublicExponent() + "].  The certificate found in [x5c] does not match the [e] property.");
    }
  }
}
