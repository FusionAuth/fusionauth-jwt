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

package io.fusionauth.jwks;

import io.fusionauth.jwks.domain.JSONWebKey;
import io.fusionauth.jwt.BaseJWTTest;
import io.fusionauth.jwt.JWTUtils;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.jwt.domain.JWT;
import io.fusionauth.jwt.domain.KeyType;
import io.fusionauth.jwt.mldsa.MLDSASigner;
import io.fusionauth.jwt.mldsa.MLDSAVerifier;
import io.fusionauth.jwt.json.Mapper;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertFalse;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

public class MLDSAJSONWebKeyTest extends BaseJWTTest {
  @DataProvider(name = "parameterSets")
  public Object[][] parameterSets() {
    // Expected thumbprints were calculated independently using the RFC 9964 required members: alg, kty and pub
    return new Object[][]{
        {"44", Algorithm.ML_DSA_44, 1312, "IFB1hPtEjyelXNaUZlbwuWX05IeyMZ4y2yyEyW02Zpg"},
        {"65", Algorithm.ML_DSA_65, 1952, "T1xt6PBIXpSNI7SUKG4jso2x3x38mf-CSTS19LQo6ms"},
        {"87", Algorithm.ML_DSA_87, 2592, "oe6OHeZuqpFH1-PlsbWzzciHAa_mWN9OQyJgZ_ZVrRw"}
    };
  }

  @Test(dataProvider = "parameterSets")
  @SuppressWarnings("unchecked")
  public void build_and_parse(String parameterSet, Algorithm algorithm, int publicKeyLength, String thumbprint) {
    PublicKey publicKey = PEM.decode(getPath("ml_dsa_" + parameterSet + "_public_key.pem")).publicKey;

    JSONWebKey key = JSONWebKey.build(publicKey);
    assertEquals(key.kty, KeyType.AKP);
    assertEquals(key.alg, algorithm);
    assertEquals(key.use, "sig");
    assertNull(key.priv);
    assertNull(key.crv);
    assertNull(key.x);
    assertEquals(Base64.getUrlDecoder().decode(key.pub).length, publicKeyLength);

    // Same result when building from the PEM
    assertEquals(JSONWebKey.build(readFile("ml_dsa_" + parameterSet + "_public_key.pem")), key);

    // JSON uses the JOSE names
    Map<String, Object> json = Mapper.deserialize(key.toJSON().getBytes(), Map.class);
    assertEquals(json.get("kty"), "AKP");
    assertEquals(json.get("alg"), "ML-DSA-" + parameterSet);
    assertEquals(json.get("pub"), key.pub);

    // JSON round trip
    JSONWebKey deserialized = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    assertEquals(deserialized, key);

    // Parse back to an equivalent public key
    assertEquals(JSONWebKey.parse(deserialized), publicKey);
    assertFalse(new JSONWebKeyParser().containsPrivateKeyParams(deserialized));

    // RFC 7638 thumbprint using the RFC 9964 required members
    assertEquals(JWTUtils.generateJWS_kid_S256(key), thumbprint);

    // A JWT signed with the seed private key can be verified with the parsed public key
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), MLDSASigner.newSigner(readFile("ml_dsa_" + parameterSet + "_private_key_seed.pem")));
    assertEquals(JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(JSONWebKey.parse(deserialized))).subject, "123");
  }

  @Test
  public void certificate() {
    // The BC FIPS X.509 CertificateFactory does not currently support ML-DSA, and returns a null public key.
    // This is slated for the 2.2.0 stream (bc-fips-2.2.0.jar)
    if (FipsEnabled) {
      return;
    }

    JSONWebKey key = JSONWebKey.build(readFile("ml_dsa_65_certificate.pem"));
    assertEquals(key.kty, KeyType.AKP);
    assertEquals(key.alg, Algorithm.ML_DSA_65);
    assertEquals(key.x5c.size(), 1);
    assertEquals(key.pub, JSONWebKey.build(PEM.decode(getPath("ml_dsa_65_public_key.pem")).publicKey).pub);

    // The x5c is verified when parsed
    assertEquals(JSONWebKey.parse(key), PEM.decode(getPath("ml_dsa_65_public_key.pem")).publicKey);

    // An x5c that does not match the public key is rejected
    JSONWebKey hacked = JSONWebKey.build(PEM.decode(getPath("ml_dsa_65_public_key.pem")).publicKey);
    hacked.pub = JSONWebKey.build(JWTUtils.generate_ML_DSA_65_KeyPair().publicKey).pub;
    hacked.x5c = key.x5c;
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(hacked));
  }

  @Test
  public void parse_invalid() {
    JSONWebKey key = JSONWebKey.build(PEM.decode(getPath("ml_dsa_44_public_key.pem")).publicKey);

    // The alg does not match the length of the public key
    JSONWebKey wrongAlg = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    wrongAlg.alg = Algorithm.ML_DSA_65;
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(wrongAlg));

    // The alg is required
    JSONWebKey missingAlg = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    missingAlg.alg = null;
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(missingAlg));

    // The pub is required
    JSONWebKey missingPub = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    missingPub.pub = null;
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(missingPub));

    // Private key params
    JSONWebKey withPriv = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    withPriv.priv = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assertTrue(new JSONWebKeyParser().containsPrivateKeyParams(withPriv));

    // The priv is a valid seed, but it does not derive the pub
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(withPriv));

    // The priv must be the 32 byte seed
    JSONWebKey shortPriv = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    shortPriv.priv = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(seed("44"), 31));
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(shortPriv));

    JSONWebKey longPriv = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
    longPriv.priv = Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(seed("44"), 33));
    expectException(JSONWebKeyParserException.class, () -> JSONWebKey.parse(longPriv));
  }

  @Test(dataProvider = "parameterSets")
  public void parse_with_priv(String parameterSet, Algorithm algorithm, int publicKeyLength, String thumbprint) {
    // An AKP JWK that includes the priv seed parses when the seed derives the pub.
    PublicKey publicKey = PEM.decode(getPath("ml_dsa_" + parameterSet + "_public_key.pem")).publicKey;
    JSONWebKey key = JSONWebKey.build(publicKey);
    key.priv = Base64.getUrlEncoder().withoutPadding().encodeToString(seed(parameterSet));
    assertEquals(JSONWebKey.parse(key), publicKey);
  }

  private byte[] seed(String parameterSet) {
    // The seed is the last 32 bytes of the RFC 9881 seed format PKCS#8 key
    String pem = readFile("ml_dsa_" + parameterSet + "_private_key_seed.pem");
    byte[] der = Base64.getMimeDecoder().decode(pem.replace(PEM.PKCS_8_PRIVATE_KEY_PREFIX, "").replace(PEM.PKCS_8_PRIVATE_KEY_SUFFIX, "").trim());
    return Arrays.copyOfRange(der, der.length - 32, der.length);
  }

  @Test(dataProvider = "parameterSets")
  @SuppressWarnings("unchecked")
  public void build_private_key(String parameterSet, Algorithm algorithm, int publicKeyLength, String thumbprint) throws Exception {
    // A JWK built from an RFC 9881 seed or both format private key contains the priv seed and the derived pub, and round trips
    // through JSON and parsing. A private key encoded without the seed, such as the expanded format or any private key prior to
    // Java 25.0.5, cannot be built into a JWK.
    PublicKey publicKey = PEM.decode(getPath("ml_dsa_" + parameterSet + "_public_key.pem")).publicKey;
    String expectedPub = JSONWebKey.build(publicKey).pub;
    String expectedPriv = Base64.getUrlEncoder().withoutPadding().encodeToString(seed(parameterSet));

    for (String format : new String[]{"seed", "both"}) {
      PrivateKey privateKey = PEM.decode(getPath("ml_dsa_" + parameterSet + "_private_key_" + format + ".pem")).privateKey;

      // RFC 9964 requires the priv to be the seed. Prior to Java 25.0.5 the JDK always encodes the private key without the seed.
      if (KeyUtils.getMLDSASeed(privateKey) == null) {
        expectException(JSONWebKeyBuilderException.class, () -> JSONWebKey.build(privateKey));
        continue;
      }

      JSONWebKey key = JSONWebKey.build(privateKey);
      assertEquals(key.kty, KeyType.AKP, format);
      assertEquals(key.alg, algorithm, format);
      assertEquals(key.use, "sig", format);
      assertEquals(key.priv, expectedPriv, format);
      assertEquals(key.pub, expectedPub, format);
      assertTrue(new JSONWebKeyParser().containsPrivateKeyParams(key), format);

      // Same result when building from the PEM
      assertEquals(JSONWebKey.build(readFile("ml_dsa_" + parameterSet + "_private_key_" + format + ".pem")), key, format);

      // JSON round trip, and parse back to the public key which also verifies the priv derives the pub
      Map<String, Object> json = Mapper.deserialize(key.toJSON().getBytes(), Map.class);
      assertEquals(json.get("priv"), expectedPriv, format);
      JSONWebKey deserialized = Mapper.deserialize(key.toJSON().getBytes(), JSONWebKey.class);
      assertEquals(deserialized, key, format);
      assertEquals(JSONWebKey.parse(deserialized), publicKey, format);

      // The thumbprint only uses the public members
      assertEquals(JWTUtils.generateJWS_kid_S256(key), thumbprint, format);
    }

    // The expanded format does not contain the seed, and the seed cannot be recovered from the expanded key
    expectException(JSONWebKeyBuilderException.class, () -> JSONWebKey.build(readFile("ml_dsa_" + parameterSet + "_private_key_expanded.pem")));
  }

  @Test
  public void build_generated_private_key() throws Exception {
    // A JWK built from a private key generated by the JDK includes the priv seed and the matching pub. Prior to Java 25.0.5 the
    // JDK encodes the private key without the seed, and the JWK cannot be built.
    io.fusionauth.jwt.domain.KeyPair keyPair = JWTUtils.generate_ML_DSA_65_KeyPair();
    PrivateKey privateKey = PEM.decode(keyPair.privateKey).privateKey;
    if (KeyUtils.getMLDSASeed(privateKey) == null) {
      // Prior to Java 25.0.5 the JDK always encodes the private key without the seed
      expectException(JSONWebKeyBuilderException.class, () -> JSONWebKey.build(privateKey));
      return;
    }

    JSONWebKey key = JSONWebKey.build(privateKey);
    assertEquals(key.alg, Algorithm.ML_DSA_65);
    assertEquals(key.pub, JSONWebKey.build(keyPair.publicKey).pub);
    assertEquals(Base64.getUrlDecoder().decode(key.priv).length, 32);
  }

  @Test
  public void add_named_properties() {
    expectException(JSONWebKeyBuilderException.class, () -> new JSONWebKey().add("pub", "foo"));
    expectException(JSONWebKeyBuilderException.class, () -> new JSONWebKey().add("priv", "foo"));
  }
}
