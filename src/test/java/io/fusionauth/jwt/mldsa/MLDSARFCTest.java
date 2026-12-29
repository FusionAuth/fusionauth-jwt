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

import io.fusionauth.jwks.domain.JSONWebKey;
import io.fusionauth.jwt.BaseJWTTest;
import io.fusionauth.jwt.InvalidJWTSignatureException;
import io.fusionauth.jwt.JWTUtils;
import io.fusionauth.jwt.Verifier;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.jwt.domain.JWT;
import io.fusionauth.jwt.domain.KeyType;
import io.fusionauth.jwt.json.Mapper;
import io.fusionauth.pem.PEMDecoderException;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Map;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;

/**
 * Tests using the examples published in RFC 9881 Appendix C (ML-DSA in X.509) and RFC 9964 Appendix A.1 (ML-DSA in JOSE).
 * The resources were extracted from the RFC text without modification.
 */
public class MLDSARFCTest extends BaseJWTTest {
  @DataProvider(name = "parameterSets")
  public Object[][] parameterSets() {
    return new Object[][]{
        {"44", Algorithm.ML_DSA_44},
        {"65", Algorithm.ML_DSA_65},
        {"87", Algorithm.ML_DSA_87}
    };
  }

  @Test(dataProvider = "parameterSets")
  public void rfc9881_examples(String parameterSet, Algorithm algorithm) throws Exception {
    // The RFC 9881 Appendix C example keys and certificates decode for each parameter set. The seed and both formats derive
    // the example public key, and every private key format signs JWTs that the example public key and certificate verify.
    PublicKey publicKey = PEM.decode(getPath("ml_dsa_" + parameterSet + "_rfc9881_public_key.pem")).publicKey;
    assertNotNull(publicKey);
    assertEquals(KeyUtils.getMLDSAParameterSet(publicKey), algorithm.getName());
    Verifier verifier = MLDSAVerifier.newVerifier(publicKey);

    // The seed and both formats derive the example public key. The example seed is 0x00 through 0x1F.
    byte[] seed = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (String format : new String[]{"seed", "both"}) {
      PEM pem = PEM.decode(getPath("ml_dsa_" + parameterSet + "_rfc9881_private_key_" + format + ".pem"));
      assertNotNull(pem.privateKey, format);
      assertEquals(pem.publicKey, publicKey, format);

      byte[] actualSeed = KeyUtils.getMLDSASeed(pem.privateKey);
      if (actualSeed != null) {
        // As of Java 25.0.5 the JDK encodes the private key with the seed
        assertEquals(actualSeed, seed, format);
      }

      String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("rfc9881"), MLDSASigner.newSigner(pem.privateKey));
      assertEquals(JWT.getDecoder().decode(encodedJWT, verifier).subject, "rfc9881", format);
    }

    // The expanded format can be used to sign, but the public key is not derived
    PEM expanded = PEM.decode(getPath("ml_dsa_" + parameterSet + "_rfc9881_private_key_expanded.pem"));
    assertNotNull(expanded.privateKey);
    assertNull(expanded.publicKey);
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("rfc9881"), MLDSASigner.newSigner(expanded.privateKey));
    assertEquals(JWT.getDecoder().decode(encodedJWT, verifier).subject, "rfc9881");

    // The example certificate contains the example public key
    // - The BC FIPS X.509 CertificateFactory does not currently support ML-DSA, and returns a null public key.
    if (!FipsEnabled) {
      PEM certificate = PEM.decode(getPath("ml_dsa_" + parameterSet + "_rfc9881_certificate.pem"));
      assertNotNull(certificate.certificate);
      assertEquals(certificate.publicKey, publicKey);
      assertEquals(JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(getPath("ml_dsa_" + parameterSet + "_rfc9881_certificate.pem"))).subject, "rfc9881");
    }
  }

  @Test
  public void rfc9881_inconsistent() {
    // The RFC 9881 Appendix C.4 both format example, whose seed and expanded key are not consistent, is rejected.
    expectException(PEMDecoderException.class, () -> PEM.decode(getPath("ml_dsa_44_rfc9881_private_key_both_inconsistent.pem")));
  }

  @Test(dataProvider = "parameterSets")
  @SuppressWarnings("unchecked")
  public void rfc9964_examples(String parameterSet, Algorithm algorithm) throws Exception {
    // The RFC 9964 Appendix A.1 example JWK parses with its thumbprint as the kid, its priv seed derives its pub, and the
    // example JWS verifies. A key derived from the seed signs JWTs that the example key verifies, and builds the same JWK when
    // the JDK encodes the private key with the seed.
    Map<String, Object> example = Mapper.deserialize(readFile("ml_dsa_" + parameterSet + "_rfc9964.json").getBytes(StandardCharsets.UTF_8), Map.class);
    JSONWebKey jwk = Mapper.deserialize(Mapper.serialize(example.get("jwk")), JSONWebKey.class);
    assertEquals(jwk.kty, KeyType.AKP);
    assertEquals(jwk.alg, algorithm);

    // The kid is the RFC 7638 thumbprint using the RFC 9964 required members
    assertEquals(JWTUtils.generateJWS_kid_S256(jwk), jwk.kid);

    // Parsing verifies the priv seed derives the pub
    PublicKey publicKey = JSONWebKey.parse(jwk);
    assertEquals(JSONWebKey.build(publicKey).pub, jwk.pub);

    // The example JWS verifies. The payload is not a JSON object, so verify the signature directly.
    String[] parts = ((String) example.get("jws")).split("\\.");
    byte[] message = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8);
    byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
    Verifier verifier = MLDSAVerifier.newVerifier(publicKey);
    verifier.verify(algorithm, message, signature);

    // A one bit change to the signature fails
    byte[] tampered = signature.clone();
    tampered[100] ^= 0x01;
    expectException(InvalidJWTSignatureException.class, () -> verifier.verify(algorithm, message, tampered));

    // The private key derived from the seed signs JWTs that the example public key verifies
    KeyPair keyPair = KeyUtils.deriveMLDSAKeyPairFromSeed(Base64.getUrlDecoder().decode(jwk.priv), algorithm.getName());
    assertEquals(keyPair.getPublic(), publicKey);
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("rfc9964"), MLDSASigner.newSigner(keyPair.getPrivate(), jwk.kid));
    assertEquals(JWT.getDecoder().decode(encodedJWT, verifier).subject, "rfc9964");

    // As of Java 25.0.5 the JDK encodes the private key with the seed, and the JWK can be built from the private key
    if (KeyUtils.getMLDSASeed(keyPair.getPrivate()) != null) {
      JSONWebKey built = JSONWebKey.build(keyPair.getPrivate());
      assertEquals(built.priv, jwk.priv);
      assertEquals(built.pub, jwk.pub);
      assertEquals(JWTUtils.generateJWS_kid_S256(built), jwk.kid);
    }
  }
}
