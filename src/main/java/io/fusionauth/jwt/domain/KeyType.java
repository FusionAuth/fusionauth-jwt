/*
 * Copyright (c) 2016-2025, FusionAuth, All Rights Reserved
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

package io.fusionauth.jwt.domain;

import java.util.Objects;

import static io.fusionauth.der.ObjectIdentifier.EC_ENCRYPTION;
import static io.fusionauth.der.ObjectIdentifier.EdDSA_25519;
import static io.fusionauth.der.ObjectIdentifier.EdDSA_448;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_44;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_65;
import static io.fusionauth.der.ObjectIdentifier.ML_DSA_87;
import static io.fusionauth.der.ObjectIdentifier.RSASSA_PSS_ENCRYPTION;
import static io.fusionauth.der.ObjectIdentifier.RSA_ENCRYPTION;

/**
 * Available Cryptographic Algorithms for Keys as described in <a href="https://tools.ietf.org/html/rfc7518#section-6.1">RFC
 * 7518 Section 6.1</a>.
 *
 * <ul> <li>ES Elliptic Curve [DDS]</li> <li>RSA as defined by  <a href="https://tools.ietf.org/html/rfc3447">RFC
 * 3447</a></li> <li>oct: Octet Sequence (used to represent symmetric keys)</li> </ul>
 * <p>
 * Currently only the RSA and EC Key Types is implemented and supported in this library.
 * </p>
 *
 * @author Daniel DeGroff
 */
public enum KeyType {
  RSA("RSA"),
  RSASSA_PSS("RSASSA-PSS"),
  EC("EC"),
  OKP("EdDSA"),
  /**
   * Algorithm Key Pair as defined by <a href="https://www.rfc-editor.org/rfc/rfc9964">RFC 9964</a>, used for ML-DSA keys.
   */
  AKP("ML-DSA");

  private final String algorithm;

  KeyType(String algorithm) {
    this.algorithm = algorithm;
  }

  public static KeyType getKeyTypeFromOid(String oid) {
    Objects.requireNonNull(oid);

    return switch (oid) {
      case EC_ENCRYPTION -> EC;
      case EdDSA_448, EdDSA_25519 -> OKP;
      case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> AKP;
      case RSA_ENCRYPTION -> RSA;
      case RSASSA_PSS_ENCRYPTION -> RSASSA_PSS;
      default -> null;
    };
  }

  public String getAlgorithm() {
    return algorithm;
  }
}
