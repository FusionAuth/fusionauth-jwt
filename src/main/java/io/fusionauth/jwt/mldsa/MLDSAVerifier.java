/*
 * Copyright (c) 2026, FusionAuth, All Rights Reserved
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

package io.fusionauth.jwt.mldsa;

import io.fusionauth.jwt.InvalidJWTSignatureException;
import io.fusionauth.jwt.InvalidKeyTypeException;
import io.fusionauth.jwt.JWTVerifierException;
import io.fusionauth.jwt.MissingPublicKeyException;
import io.fusionauth.jwt.Verifier;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;

/**
 * This class can verify a JWT signed using ML-DSA-44, ML-DSA-65 or ML-DSA-87 as defined by FIPS 204 and RFC 9964.
 * <p>
 * The verifier will only verify a JWT signed with the algorithm matching the parameter set of the provided public key.
 */
public class MLDSAVerifier implements Verifier {
  private final Algorithm algorithm;

  private final PublicKey publicKey;

  private MLDSAVerifier(PublicKey publicKey) {
    Objects.requireNonNull(publicKey);

    this.publicKey = publicKey;
    this.algorithm = getAlgorithm(publicKey);
  }

  private MLDSAVerifier(String publicKey) {
    Objects.requireNonNull(publicKey);

    PEM pem = PEM.decode(publicKey);
    if (pem.publicKey == null) {
      throw new MissingPublicKeyException("The provided PEM encoded string did not contain a public key.");
    }

    this.publicKey = pem.publicKey;
    this.algorithm = getAlgorithm(pem.publicKey);
  }

  /**
   * Return a new instance of the ML-DSA Verifier with the provided public key.
   *
   * @param path The path to the public key PEM.
   * @return a new instance of the ML-DSA verifier.
   */
  public static MLDSAVerifier newVerifier(Path path) {
    Objects.requireNonNull(path);

    try {
      return new MLDSAVerifier(new String(Files.readAllBytes(path)));
    } catch (IOException e) {
      throw new JWTVerifierException("Unable to read the file from path [" + path.toAbsolutePath() + "]", e);
    }
  }

  /**
   * Return a new instance of the ML-DSA Verifier with the provided public key.
   *
   * @param bytes The bytes of the public key in PEM format.
   * @return a new instance of the ML-DSA verifier.
   */
  public static MLDSAVerifier newVerifier(byte[] bytes) {
    Objects.requireNonNull(bytes);
    return new MLDSAVerifier(new String(bytes));
  }

  /**
   * Return a new instance of the ML-DSA Verifier with the provided public key.
   *
   * @param publicKey The public key PEM.
   * @return a new instance of the ML-DSA verifier.
   */
  public static MLDSAVerifier newVerifier(String publicKey) {
    return new MLDSAVerifier(publicKey);
  }

  /**
   * Return a new instance of the ML-DSA Verifier with the provided public key.
   *
   * @param publicKey The public key object.
   * @return a new instance of the ML-DSA verifier.
   */
  public static MLDSAVerifier newVerifier(PublicKey publicKey) {
    return new MLDSAVerifier(publicKey);
  }

  private static Algorithm getAlgorithm(PublicKey publicKey) {
    if (!KeyUtils.isMLDSAKey(publicKey)) {
      throw new InvalidKeyTypeException("Expecting an ML-DSA public key, but found [" + publicKey.getAlgorithm() + "].");
    }

    String parameterSet;
    try {
      parameterSet = KeyUtils.getMLDSAParameterSet(publicKey);
    } catch (IOException e) {
      throw new InvalidKeyTypeException("Unable to read the ML-DSA parameter set from the public key. " + e.getMessage());
    }

    Algorithm algorithm = parameterSet == null ? null : Algorithm.fromName(parameterSet);
    if (algorithm == null) {
      throw new InvalidKeyTypeException("Unsupported ML-DSA parameter set reported by the public key. [" + parameterSet + "].");
    }

    // The JDK accepts a BIT STRING with unused bits, the public key must be whole bytes of the length for the parameter set.
    // A key without an encoded form, such as one held by an HSM, cannot be checked.
    if (publicKey.getEncoded() != null) {
      try {
        KeyUtils.getMLDSAPublicKeyBytes(publicKey);
      } catch (IOException | IllegalArgumentException e) {
        throw new InvalidKeyTypeException("The ML-DSA public key is not encoded correctly. " + e.getMessage());
      }
    }

    return algorithm;
  }

  @Override
  public boolean canVerify(Algorithm algorithm) {
    return this.algorithm == algorithm;
  }

  @Override
  public void verify(Algorithm algorithm, byte[] message, byte[] signature) {
    Objects.requireNonNull(algorithm);
    Objects.requireNonNull(message);
    Objects.requireNonNull(signature);

    // An ML-DSA signature has a fixed length for each parameter set, anything else is not a valid signature.
    if (signature.length != KeyUtils.getMLDSASignatureLength(algorithm.getName())) {
      throw new InvalidJWTSignatureException();
    }

    try {
      // RFC 9964 requires the context to be the empty string, this is the default for the JCA.
      Signature verifier = Signature.getInstance(algorithm.getName());
      verifier.initVerify(publicKey);
      verifier.update(message);

      boolean verified;
      try {
        verified = verifier.verify(signature);
      } catch (SignatureException e) {
        // The provider signals a malformed signature, such as an invalid hint encoding, using an exception
        verified = false;
      }

      if (!verified) {
        throw new InvalidJWTSignatureException();
      }
    } catch (InvalidKeyException | NoSuchAlgorithmException | SignatureException e) {
      throw new JWTVerifierException("An unexpected exception occurred when attempting to verify the JWT", e);
    }
  }
}
