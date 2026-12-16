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

import io.fusionauth.jwt.InvalidKeyTypeException;
import io.fusionauth.jwt.JWTSigningException;
import io.fusionauth.jwt.MissingPrivateKeyException;
import io.fusionauth.jwt.Signer;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.SignatureException;
import java.util.Objects;

/**
 * This class can sign a JWT using ML-DSA-44, ML-DSA-65 or ML-DSA-87 as defined by FIPS 204 and RFC 9964.
 * <p>
 * The algorithm is determined by the parameter set of the provided private key.
 *
 * @author Brent Halsey
 */
public class MLDSASigner implements Signer {
  private final Algorithm algorithm;

  private final String kid;

  private final PrivateKey privateKey;

  private MLDSASigner(PrivateKey privateKey, String kid) {
    Objects.requireNonNull(privateKey);

    this.kid = kid;
    this.privateKey = privateKey;
    this.algorithm = getAlgorithm(privateKey);
  }

  private MLDSASigner(String privateKey, String kid) {
    Objects.requireNonNull(privateKey);

    PEM pem = PEM.decode(privateKey);
    if (pem.privateKey == null) {
      throw new MissingPrivateKeyException("The provided PEM encoded string did not contain a private key.");
    }

    this.kid = kid;
    this.privateKey = pem.privateKey;
    this.algorithm = getAlgorithm(pem.privateKey);
  }

  /**
   * Build a new ML-DSA signer.
   *
   * @param privateKey The private key.
   * @param kid        The key identifier. This will be used by the JWTEncoder to write the 'kid' header.
   * @return a new ML-DSA signer.
   */
  public static MLDSASigner newSigner(PrivateKey privateKey, String kid) {
    return new MLDSASigner(privateKey, kid);
  }

  /**
   * Build a new ML-DSA signer.
   *
   * @param privateKey The private key.
   * @return a new ML-DSA signer.
   */
  public static MLDSASigner newSigner(PrivateKey privateKey) {
    return new MLDSASigner(privateKey, null);
  }

  /**
   * Build a new ML-DSA signer.
   *
   * @param privateKey The private key PEM.
   * @param kid        The key identifier. This will be used by the JWTEncoder to write the 'kid' header.
   * @return a new ML-DSA signer.
   */
  public static MLDSASigner newSigner(String privateKey, String kid) {
    return new MLDSASigner(privateKey, kid);
  }

  /**
   * Build a new ML-DSA signer.
   *
   * @param privateKey The private key PEM.
   * @return a new ML-DSA signer.
   */
  public static MLDSASigner newSigner(String privateKey) {
    return new MLDSASigner(privateKey, null);
  }

  private static Algorithm getAlgorithm(PrivateKey privateKey) {
    if (!KeyUtils.isMLDSAKey(privateKey)) {
      throw new InvalidKeyTypeException("Expecting an ML-DSA private key, but found [" + privateKey.getAlgorithm() + "].");
    }

    String parameterSet;
    try {
      parameterSet = KeyUtils.getMLDSAParameterSet(privateKey);
    } catch (IOException e) {
      throw new InvalidKeyTypeException("Unable to read the ML-DSA parameter set from the private key. " + e.getMessage());
    }

    Algorithm algorithm = parameterSet == null ? null : Algorithm.fromName(parameterSet);
    if (algorithm == null) {
      throw new InvalidKeyTypeException("Unsupported ML-DSA parameter set reported by the private key. [" + parameterSet + "].");
    }

    return algorithm;
  }

  @Override
  public Algorithm getAlgorithm() {
    return algorithm;
  }

  @Override
  public String getKid() {
    return kid;
  }

  @Override
  public byte[] sign(String message) {
    Objects.requireNonNull(message);

    try {
      // RFC 9964 requires the context to be the empty string, this is the default for the JCA.
      Signature signature = Signature.getInstance(algorithm.getName());
      signature.initSign(privateKey);
      signature.update(message.getBytes(StandardCharsets.UTF_8));

      return signature.sign();
    } catch (InvalidKeyException | NoSuchAlgorithmException | SignatureException e) {
      throw new JWTSigningException("An unexpected exception occurred when attempting to sign the JWT", e);
    }
  }
}
