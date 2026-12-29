/*
 * Copyright (c) 2018-2026, FusionAuth, All Rights Reserved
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

package io.fusionauth.jwt;

import io.fusionauth.jwt.domain.Algorithm;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * Helpers for OpenID Connect.
 *
 * @author Daniel DeGroff
 */
public class OpenIDConnect {

  /**
   * Generate the hash of the Access Token specified by the OpenID Connect Core spec for the <code>at_hash</code> claim.
   *
   * @param accessToken the ASCII form of the access token
   * @param algorithm   the algorithm to be used when encoding the Id Token
   * @return a hash to be used as the <code>at_hash</code> claim in the Id Token claim payload
   */
  public static String at_hash(String accessToken, Algorithm algorithm) {
    return generate_hash(accessToken, algorithm);
  }

  /**
   * Generate the hash of the Authorization Code as specified by the OpenID Connect Core spec for the <code>c_hash</code> claim.
   *
   * @param authorizationCode the ASCII form of the authorization code
   * @param algorithm         the algorithm to be used when encoding the Id Token
   * @return a hash to be used as the <code>c_hash</code> claim in the Id Token claim payload
   */
  public static String c_hash(String authorizationCode, Algorithm algorithm) {
    return generate_hash(authorizationCode, algorithm);
  }

  private static String generate_hash(String string, Algorithm algorithm) {
    Objects.requireNonNull(string);
    Objects.requireNonNull(algorithm);

    MessageDigest messageDigest;
    int leftMostBits = switch (algorithm) {
      case ES256, HS256, RS256 -> {
        messageDigest = getDigest("SHA-256");
        yield 128; // 32 * 8 / 2 = 256
      }
      case ES384, HS384, RS384 -> {
        messageDigest = getDigest("SHA-384");
        yield 192; // 48 * 8 / 2 = 192
      }
      case Ed25519, ES512, HS512, RS512 -> {
        messageDigest = getDigest("SHA-512");
        yield 256; // 64 * 8 / 2 = 256
      }
      case Ed448 -> {
        // Ed448 uses a 114 byte SHAKE256 hash. The recommended hash length here is the same, see discussion thread:
        // - https://bitbucket.org/openid/connect/issues/1125
        // SHAKE256 is provided by the default JCA since Java 25 (also available via third-party providers such as Bouncy Castle).
        messageDigest = getDigest("SHAKE256");
        yield 456; // 114 * 8 / 2 = 456
      }
      case ML_DSA_44, ML_DSA_65, ML_DSA_87 -> {
        // OpenID Connect Token Hash Algorithms 1.0 specifies a 64 byte SHAKE256 output for ML-DSA. The JCA SHAKE256 digest
        // produces 64 bytes, and since SHAKE256 is an XOF, the left-most half is the same as a longer output truncated.
        // - https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html
        messageDigest = getDigest("SHAKE256");
        yield 256; // 64 * 8 / 2 = 256
      }
      default ->
          throw new IllegalArgumentException("You specified an unsupported algorithm. The algorithm [" + algorithm + "]"
              + " is not supported. You must use Ed25519, Ed448, ES256, ES384, ES512, HS256, HS384, HS512, ML-DSA-44, ML-DSA-65, ML-DSA-87, RS256, RS384 or RS512.");
    };

    byte[] digest = string.getBytes(StandardCharsets.UTF_8);
    digest = messageDigest.digest(digest);

    int toIndex = Math.min(digest.length, leftMostBits / 8);
    byte[] leftMostBytes = Arrays.copyOfRange(digest, 0, toIndex);

    return new String(Base64.getUrlEncoder().withoutPadding().encode(leftMostBytes));
  }

  private static MessageDigest getDigest(String digest) {
    try {
      return MessageDigest.getInstance(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new RuntimeException(e);
    }
  }
}
