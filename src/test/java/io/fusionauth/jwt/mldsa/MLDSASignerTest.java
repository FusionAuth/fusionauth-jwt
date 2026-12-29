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

import io.fusionauth.der.DerInputStream;
import io.fusionauth.der.DerOutputStream;
import io.fusionauth.der.DerValue;
import io.fusionauth.der.Tag;
import io.fusionauth.jwt.BaseJWTTest;
import io.fusionauth.jwt.InvalidJWTSignatureException;
import io.fusionauth.jwt.InvalidKeyTypeException;
import io.fusionauth.jwt.JWTUtils;
import io.fusionauth.jwt.MissingVerifierException;
import io.fusionauth.jwt.Signer;
import io.fusionauth.jwt.Verifier;
import io.fusionauth.jwt.domain.Algorithm;
import io.fusionauth.jwt.domain.JWT;
import io.fusionauth.jwt.domain.KeyPair;
import io.fusionauth.jwt.ec.ECSigner;
import io.fusionauth.jwt.ec.ECVerifier;
import io.fusionauth.pem.PEMDecoderException;
import io.fusionauth.pem.domain.PEM;
import io.fusionauth.security.KeyUtils;
import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AsymmetricKey;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertNotNull;
import static org.testng.Assert.assertNull;
import static org.testng.Assert.assertTrue;

public class MLDSASignerTest extends BaseJWTTest {
  @DataProvider(name = "parameterSets")
  public Object[][] parameterSets() {
    return new Object[][]{
        {"44", Algorithm.ML_DSA_44},
        {"65", Algorithm.ML_DSA_65},
        {"87", Algorithm.ML_DSA_87}
    };
  }

  @Test(dataProvider = "parameterSets")
  public void signAndVerify(String parameterSet, Algorithm algorithm) {
    Verifier verifier = MLDSAVerifier.newVerifier(getPath("ml_dsa_" + parameterSet + "_public_key.pem"));

    // Each of the RFC 9881 private key formats can be used to sign
    for (String format : new String[]{"seed", "expanded", "both"}) {
      JWT jwt = new JWT().setSubject("1234567890");
      Signer signer = MLDSASigner.newSigner(readFile("ml_dsa_" + parameterSet + "_private_key_" + format + ".pem"), "abc");
      assertEquals(signer.getAlgorithm(), algorithm);
      assertEquals(signer.getKid(), "abc");

      String encodedJWT = JWT.getEncoder().encode(jwt, signer);

      // The alg header uses the JOSE name
      String header = new String(Base64.getUrlDecoder().decode(encodedJWT.split("\\.")[0]), StandardCharsets.UTF_8);
      assertTrue(header.contains("\"alg\":\"ML-DSA-" + parameterSet + "\""), header);
      assertTrue(header.contains("\"kid\":\"abc\""), header);

      JWT actual = JWT.getDecoder().decode(encodedJWT, verifier);
      assertEquals(actual.subject, jwt.subject);
      assertEquals(actual.header.algorithm, algorithm);
    }
  }

  @Test(dataProvider = "parameterSets")
  public void signAndVerify_keyObjects(String parameterSet, Algorithm algorithm) {
    PEM pem = PEM.decode(getPath("ml_dsa_" + parameterSet + "_private_key_seed.pem"));
    Signer signer = MLDSASigner.newSigner(pem.privateKey);
    assertEquals(signer.getAlgorithm(), algorithm);
    assertNull(signer.getKid());

    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), signer);
    JWT actual = JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(pem.publicKey));
    assertEquals(actual.subject, "123");
  }

  @Test
  public void generated_keys() {
    KeyPair[] keyPairs = {JWTUtils.generate_ML_DSA_44_KeyPair(), JWTUtils.generate_ML_DSA_65_KeyPair(), JWTUtils.generate_ML_DSA_87_KeyPair()};
    Algorithm[] algorithms = {Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87};

    for (int i = 0; i < keyPairs.length; i++) {
      Signer signer = MLDSASigner.newSigner(keyPairs[i].privateKey);
      assertEquals(signer.getAlgorithm(), algorithms[i]);

      String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), signer);
      JWT actual = JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(keyPairs[i].publicKey));
      assertEquals(actual.subject, "123");
      assertEquals(actual.header.algorithm, algorithms[i]);
    }
  }

  @Test
  public void verify_openssl_signed() {
    // Signed using OpenSSL 'pkeyutl -sign -rawin' (pure ML-DSA, empty context)
    String encodedJWT = readFile("ml_dsa_65_openssl_signed.jwt").trim();

    JWT actual = JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(getPath("ml_dsa_65_public_key.pem")));
    assertEquals(actual.subject, "openssl");
    assertEquals(actual.header.algorithm, Algorithm.ML_DSA_65);

    // The certificate can be used to verify as well
    // - The BC FIPS X.509 CertificateFactory does not currently support ML-DSA, and returns a null public key.
    if (!FipsEnabled) {
      actual = JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(getPath("ml_dsa_65_certificate.pem")));
      assertEquals(actual.subject, "openssl");
    }
  }

  @Test(dataProvider = "parameterSets")
  public void verify_malformed_signature(String parameterSet, Algorithm algorithm) {
    // A JWT whose signature has the wrong length, or cannot be parsed by the provider, fails as an invalid signature rather
    // than an unexpected verifier error.
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), MLDSASigner.newSigner(readFile("ml_dsa_" + parameterSet + "_private_key_seed.pem")));
    Verifier verifier = MLDSAVerifier.newVerifier(getPath("ml_dsa_" + parameterSet + "_public_key.pem"));
    String[] parts = encodedJWT.split("\\.");
    byte[] signature = Base64.getUrlDecoder().decode(parts[2]);
    assertEquals(signature.length, KeyUtils.getMLDSASignatureLength(algorithm.getName()));

    // A signature of the wrong length, or one the provider cannot parse, is an invalid signature. An empty signature is
    // handled by the decoder as an unsecured JWT.
    byte[] corrupted = signature.clone();
    corrupted[corrupted.length - 1] ^= (byte) 0xFF; // The trailing bytes encode the hints
    for (byte[] bad : new byte[][]{new byte[1], Arrays.copyOf(signature, signature.length - 1), Arrays.copyOf(signature, signature.length + 1), corrupted}) {
      String malformed = parts[0] + "." + parts[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(bad);
      expectException(InvalidJWTSignatureException.class, () -> JWT.getDecoder().decode(malformed, verifier));
    }
  }

  @Test
  public void verify_failures() {
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), MLDSASigner.newSigner(readFile("ml_dsa_44_private_key_seed.pem")));

    // A verifier for a different parameter set can not verify the JWT
    expectException(MissingVerifierException.class, () -> JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(getPath("ml_dsa_65_public_key.pem"))));

    // Tamper with the payload
    String[] parts = encodedJWT.split("\\.");
    String tampered = parts[0] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString("{\"sub\":\"456\"}".getBytes(StandardCharsets.UTF_8)) + "." + parts[2];
    expectException(InvalidJWTSignatureException.class, () -> JWT.getDecoder().decode(tampered, MLDSAVerifier.newVerifier(getPath("ml_dsa_44_public_key.pem"))));

    // Signed by a different ML-DSA-44 key
    String other = JWT.getEncoder().encode(new JWT().setSubject("123"), MLDSASigner.newSigner(JWTUtils.generate_ML_DSA_44_KeyPair().privateKey));
    expectException(InvalidJWTSignatureException.class, () -> JWT.getDecoder().decode(other, MLDSAVerifier.newVerifier(getPath("ml_dsa_44_public_key.pem"))));

    // An EC verifier cannot verify an ML-DSA signed JWT, and the reverse
    expectException(MissingVerifierException.class, () -> JWT.getDecoder().decode(encodedJWT, ECVerifier.newVerifier(getPath("ec_public_key_p_256.pem"))));
    String ecJWT = JWT.getEncoder().encode(new JWT().setSubject("123"), ECSigner.newSHA256Signer(readFile("ec_private_key_p_256.pem")));
    expectException(MissingVerifierException.class, () -> JWT.getDecoder().decode(ecJWT, MLDSAVerifier.newVerifier(getPath("ml_dsa_44_public_key.pem"))));
  }

  @Test
  public void invalid_keys() {
    expectException(InvalidKeyTypeException.class, () -> MLDSASigner.newSigner(readFile("ec_private_key_p_256.pem")));
    expectException(InvalidKeyTypeException.class, () -> MLDSASigner.newSigner(PEM.decode(getPath("ed_dsa_ed25519_private_key.pem")).privateKey));
    expectException(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(getPath("ec_public_key_p_256.pem")));
    expectException(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(PEM.decode(getPath("ed_dsa_ed25519_public_key.pem")).publicKey));
  }

  @Test(dataProvider = "parameterSets")
  public void pem_decode(String parameterSet, Algorithm algorithm) {
    PEM publicPEM = PEM.decode(getPath("ml_dsa_" + parameterSet + "_public_key.pem"));
    assertNotNull(publicPEM.publicKey);
    assertNull(publicPEM.privateKey);

    // The seed and both formats contain the seed, so the public key is derived
    for (String format : new String[]{"seed", "both"}) {
      PEM pem = PEM.decode(getPath("ml_dsa_" + parameterSet + "_private_key_" + format + ".pem"));
      assertNotNull(pem.privateKey);
      assertEquals(pem.publicKey, publicPEM.publicKey, format);
    }

    // The expanded format does not easily allow the public key to be derived
    PEM expanded = PEM.decode(getPath("ml_dsa_" + parameterSet + "_private_key_expanded.pem"));
    assertNotNull(expanded.privateKey);
    assertNull(expanded.publicKey);

    // All three formats represent the same key pair. The encoded form of a seed derived key depends on the provider and the
    // jdk.mldsa.pkcs8.encoding security property, so prove it by verifying a signature from the expanded key instead.
    String encodedJWT = JWT.getEncoder().encode(new JWT().setSubject("1234567890"), MLDSASigner.newSigner(expanded.privateKey));
    assertEquals(JWT.getDecoder().decode(encodedJWT, MLDSAVerifier.newVerifier(publicPEM.publicKey)).subject, "1234567890");

    // Round trip through the encoder
    String encoded = PEM.encode(publicPEM.publicKey);
    assertEquals(PEM.decode(encoded).publicKey, publicPEM.publicKey);
    encoded = PEM.encode(expanded.privateKey);
    assertEquals(PEM.decode(encoded).privateKey.getEncoded(), expanded.privateKey.getEncoded());
  }

  @Test
  public void pem_decode_inconsistent_seed() {
    // The seed and the expanded key do not match
    expectException(PEMDecoderException.class, () -> PEM.decode(getPath("ml_dsa_44_private_key_both_inconsistent.pem")));
  }

  @Test
  public void pem_decode_truncated_seed() throws Exception {
    // Drop the last byte of the seed and adjust the outer lengths so that only the nested seed length is wrong. The seed
    // indicates 32 bytes follow, but only 31 are available, the missing byte must not be filled in.
    String pem = readFile("ml_dsa_44_private_key_seed.pem");
    byte[] der = Base64.getMimeDecoder().decode(pem.replace(PEM.PKCS_8_PRIVATE_KEY_PREFIX, "").replace(PEM.PKCS_8_PRIVATE_KEY_SUFFIX, "").trim());
    assertEquals(der[1], 0x34);
    assertEquals(der[19], 0x22);
    assertEquals(der[21], 0x20);

    byte[] truncated = Arrays.copyOf(der, der.length - 1);
    truncated[1] = 0x33;
    truncated[19] = 0x21;

    String truncatedPEM = PEM.PKCS_8_PRIVATE_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(truncated) + "\n" + PEM.PKCS_8_PRIVATE_KEY_SUFFIX;
    expectException(PEMDecoderException.class, () -> PEM.decode(truncatedPEM));
  }

  @Test
  public void pem_decode_inconsistent_K() {
    // Modify only K in the expanded key. K is only used as the source of randomness when signing, so the expanded key can still
    // produce valid signatures, but it does not match the seed. The expanded key (ρ, K, tr, s1, s2, t0) ends the encoding.
    String pem = readFile("ml_dsa_44_private_key_both.pem");
    byte[] der = Base64.getMimeDecoder().decode(pem.replace(PEM.PKCS_8_PRIVATE_KEY_PREFIX, "").replace(PEM.PKCS_8_PRIVATE_KEY_SUFFIX, "").trim());
    der[der.length - 2560 + 32] ^= 0x01;

    String modifiedPEM = PEM.PKCS_8_PRIVATE_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n" + PEM.PKCS_8_PRIVATE_KEY_SUFFIX;
    expectException(PEMDecoderException.class, () -> PEM.decode(modifiedPEM));
  }

  @Test
  public void pem_decode_strict_encoding() throws Exception {
    // ML-DSA keys are decoded strictly as defined by RFC 9881. AlgorithmIdentifier parameters, unused bits in the public key,
    // data following the private key or the encoded key, and private key CHOICE tags that only match by tag number are rejected.
    byte[] oid = mlDSA44OID();
    byte[] seed = Arrays.copyOfRange(der("ml_dsa_44_private_key_seed.pem"), 22, 54);
    byte[] publicKey = Arrays.copyOfRange(der("ml_dsa_44_public_key.pem"), 22, 22 + 1312);
    byte[] expandedKey = expandedKey("ml_dsa_44_private_key_expanded.pem");

    // Control, the helpers build valid keys
    assertEquals(PEM.decode(pkcs8(algorithmIdentifier(oid, null), new DerValue(0x80, seed), null)).publicKey, PEM.decode(getPath("ml_dsa_44_public_key.pem")).publicKey);
    assertEquals(PEM.decode(spki(algorithmIdentifier(oid, null), bitString(0, publicKey))).publicKey, PEM.decode(getPath("ml_dsa_44_public_key.pem")).publicKey);
    assertNotNull(PEM.decode(pkcs8(algorithmIdentifier(oid, null), new DerValue(Tag.OctetString, expandedKey), null)).privateKey);

    // RFC 9881 Section 2 - the AlgorithmIdentifier parameters must be absent, NULL is not allowed
    byte[] nullParameters = {Tag.Null, 0x00};
    expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(algorithmIdentifier(oid, nullParameters), new DerValue(0x80, seed), null)));
    expectException(PEMDecoderException.class, () -> PEM.decode(spki(algorithmIdentifier(oid, nullParameters), bitString(0, publicKey))));

    // The public key BIT STRING must not have unused bits
    expectException(PEMDecoderException.class, () -> PEM.decode(spki(algorithmIdentifier(oid, null), bitString(1, publicKey))));

    // No data may follow the private key CHOICE, or the DER encoded key
    byte[] trailing = {Tag.Null, 0x00};
    expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(algorithmIdentifier(oid, null), new DerValue(0x80, seed), trailing)));
    expectException(PEMDecoderException.class, () -> PEM.decode(appendTrailing(pkcs8(algorithmIdentifier(oid, null), new DerValue(0x80, seed), null), trailing)));
    expectException(PEMDecoderException.class, () -> PEM.decode(appendTrailing(spki(algorithmIdentifier(oid, null), bitString(0, publicKey)), trailing)));

    // The CHOICE alternatives are identified by the complete tag byte. [4] is not an OCTET STRING, and [0] constructed is not a seed.
    expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(algorithmIdentifier(oid, null), new DerValue(0x84, expandedKey), null)));
    expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(algorithmIdentifier(oid, null), new DerValue(0xA0, seed), null)));
    DerValue bothWithContextTag = new DerValue(Tag.Sequence, new DerOutputStream()
        .writeValue(new DerValue(0x84, seed))
        .writeValue(new DerValue(Tag.OctetString, expandedKey)));
    expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(algorithmIdentifier(oid, null), bothWithContextTag, null)));
  }

  @Test
  public void pem_decode_v2_public_key_ignored() throws Exception {
    // A version 2 OneAsymmetricKey containing a different public key decodes to the public key derived from the seed, the
    // embedded public key is ignored.
    byte[] seed = Arrays.copyOfRange(der("ml_dsa_44_private_key_seed.pem"), 22, 54);
    byte[] otherPublicKey = Arrays.copyOfRange(Base64.getMimeDecoder().decode(JWTUtils.generate_ML_DSA_44_KeyPair().publicKey.replaceAll("-----[A-Z ]+-----", "").trim()), 22, 22 + 1312);

    byte[] bitString = new byte[otherPublicKey.length + 1];
    System.arraycopy(otherPublicKey, 0, bitString, 1, otherPublicKey.length);
    byte[] der = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.ONE))
            .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier(mlDSA44OID(), null)))
            .writeValue(new DerValue(Tag.OctetString, new DerOutputStream().writeValue(new DerValue(0x80, seed)).toByteArray()))
            .writeValue(new DerValue(0x81, bitString))))
        .toByteArray();

    PEM pem = PEM.decode(PEM.PKCS_8_PRIVATE_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n" + PEM.PKCS_8_PRIVATE_KEY_SUFFIX);
    assertEquals(pem.publicKey, PEM.decode(getPath("ml_dsa_44_public_key.pem")).publicKey);
  }

  @Test
  public void verifier_unused_bits_public_key() throws Exception {
    // A verifier cannot be built from a public key whose BIT STRING has unused bits, even when the JDK accepted the encoding.
    byte[] publicKey = Arrays.copyOfRange(der("ml_dsa_44_public_key.pem"), 22, 22 + 1312);
    byte[] spki = Base64.getMimeDecoder().decode(spki(algorithmIdentifier(mlDSA44OID(), null), bitString(1, publicKey)).replaceAll("-----[A-Z ]+-----", "").trim());
    PublicKey key = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki));
    expectException(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(key));
  }

  @Test
  public void non_extractable_keys() throws Exception {
    // A key that cannot be exported, such as one held by an HSM, has no encoded form but reports its parameter set. The signer
    // and verifier use the reported parameter set, and a key that reports neither is rejected rather than failing unexpectedly.
    for (Algorithm algorithm : new Algorithm[]{Algorithm.ML_DSA_44, Algorithm.ML_DSA_65, Algorithm.ML_DSA_87}) {
      NamedParameterSpec spec = new NamedParameterSpec(algorithm.getName());
      assertEquals(KeyUtils.getMLDSAParameterSet(new NonExtractablePrivateKey(spec)), algorithm.getName());
      assertEquals(MLDSASigner.newSigner(new NonExtractablePrivateKey(spec)).getAlgorithm(), algorithm);
      assertTrue(MLDSAVerifier.newVerifier(new NonExtractablePublicKey(spec)).canVerify(algorithm));
    }

    assertNull(KeyUtils.getMLDSAParameterSet(new NonExtractablePrivateKey(null)));
    expectException(InvalidKeyTypeException.class, () -> MLDSASigner.newSigner(new NonExtractablePrivateKey(null)));
    expectException(InvalidKeyTypeException.class, () -> MLDSAVerifier.newVerifier(new NonExtractablePublicKey(null)));
  }

  @Test
  public void pem_decode_version() throws Exception {
    // The OneAsymmetricKey version of an ML-DSA private key must be v1 (0), or v2 (1) which is required when the public key is
    // present. Any other version, a version that is not minimally encoded, or an unexpected value after the private key is
    // rejected for both the seed and the expanded key formats.
    byte[] oid = mlDSA44OID();
    byte[] seed = Arrays.copyOfRange(der("ml_dsa_44_private_key_seed.pem"), 22, 54);
    byte[] expandedKey = expandedKey("ml_dsa_44_private_key_expanded.pem");
    byte[] publicKey = Arrays.copyOfRange(der("ml_dsa_44_public_key.pem"), 22, 22 + 1312);
    DerValue publicKeyField = new DerValue(0x81, bitString(0, publicKey));
    DerValue attributes = new DerValue(0xA0, new byte[]{0x30, 0x00});

    for (DerValue privateKey : new DerValue[]{new DerValue(0x80, seed), new DerValue(Tag.OctetString, expandedKey)}) {
      // Valid versions and optional values
      assertNotNull(PEM.decode(pkcs8(new DerValue(BigInteger.ZERO), oid, privateKey)).privateKey);
      assertNotNull(PEM.decode(pkcs8(new DerValue(BigInteger.ONE), oid, privateKey)).privateKey);
      assertNotNull(PEM.decode(pkcs8(new DerValue(BigInteger.ONE), oid, privateKey, publicKeyField)).privateKey);
      assertNotNull(PEM.decode(pkcs8(new DerValue(BigInteger.ZERO), oid, privateKey, attributes)).privateKey);
      assertNotNull(PEM.decode(pkcs8(new DerValue(BigInteger.ONE), oid, privateKey, attributes, publicKeyField)).privateKey);

      // Unsupported or malformed versions
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.TWO), oid, privateKey)));
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.valueOf(-1)), oid, privateKey)));
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(Tag.Integer, new byte[]{0x00, 0x00}), oid, privateKey)));

      // The public key requires v2
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.ZERO), oid, privateKey, publicKeyField)));

      // Values out of order, repeated, or not defined by RFC 5958
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.ONE), oid, privateKey, publicKeyField, attributes)));
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.ONE), oid, privateKey, publicKeyField, publicKeyField)));
      expectException(PEMDecoderException.class, () -> PEM.decode(pkcs8(new DerValue(BigInteger.ZERO), oid, privateKey, new DerValue(0x82, new byte[]{0x00}))));
    }
  }

  private byte[] algorithmIdentifier(byte[] oid, byte[] parameters) throws Exception {
    DerOutputStream os = new DerOutputStream().writeValue(new DerValue(Tag.ObjectIdentifier, oid));
    byte[] encoded = os.toByteArray();
    if (parameters == null) {
      return encoded;
    }

    byte[] result = Arrays.copyOf(encoded, encoded.length + parameters.length);
    System.arraycopy(parameters, 0, result, encoded.length, parameters.length);
    return result;
  }

  private String appendTrailing(String pem, byte[] trailing) {
    boolean isPrivate = pem.startsWith(PEM.PKCS_8_PRIVATE_KEY_PREFIX);
    String prefix = isPrivate ? PEM.PKCS_8_PRIVATE_KEY_PREFIX : PEM.X509_PUBLIC_KEY_PREFIX;
    String suffix = isPrivate ? PEM.PKCS_8_PRIVATE_KEY_SUFFIX : PEM.X509_PUBLIC_KEY_SUFFIX;
    byte[] der = Base64.getMimeDecoder().decode(pem.replace(prefix, "").replace(suffix, "").trim());
    byte[] result = Arrays.copyOf(der, der.length + trailing.length);
    System.arraycopy(trailing, 0, result, der.length, trailing.length);
    return prefix + "\n" + Base64.getMimeEncoder().encodeToString(result) + "\n" + suffix;
  }

  private byte[] bitString(int unusedBits, byte[] value) {
    byte[] bitString = new byte[value.length + 1];
    bitString[0] = (byte) unusedBits;
    System.arraycopy(value, 0, bitString, 1, value.length);
    return bitString;
  }

  private byte[] der(String file) {
    return Base64.getMimeDecoder().decode(readFile(file).replaceAll("-----[A-Z ]+-----", "").trim());
  }

  private byte[] expandedKey(String file) throws Exception {
    // The expandedKey format PKCS#8 key ends with the expanded key OCTET STRING
    DerValue[] sequence = new DerInputStream(der(file)).getSequence();
    return new DerInputStream(sequence[2].toByteArray()).readDerValue().toByteArray();
  }

  private byte[] mlDSA44OID() throws Exception {
    DerValue[] sequence = new DerInputStream(der("ml_dsa_44_public_key.pem")).getSequence();
    return new DerInputStream(sequence[0].toByteArray()).getOID().value;
  }

  private String pkcs8(byte[] algorithmIdentifier, DerValue privateKey, byte[] trailing) throws Exception {
    byte[] choice = new DerOutputStream().writeValue(privateKey).toByteArray();
    if (trailing != null) {
      byte[] withTrailing = Arrays.copyOf(choice, choice.length + trailing.length);
      System.arraycopy(trailing, 0, withTrailing, choice.length, trailing.length);
      choice = withTrailing;
    }

    byte[] der = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(BigInteger.ZERO))
            .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier))
            .writeValue(new DerValue(Tag.OctetString, choice))))
        .toByteArray();
    return PEM.PKCS_8_PRIVATE_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n" + PEM.PKCS_8_PRIVATE_KEY_SUFFIX;
  }

  private String pkcs8(DerValue version, byte[] oid, DerValue privateKey, DerValue... values) throws Exception {
    DerOutputStream sequence = new DerOutputStream()
        .writeValue(version)
        .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier(oid, null)))
        .writeValue(new DerValue(Tag.OctetString, new DerOutputStream().writeValue(privateKey).toByteArray()));
    for (DerValue value : values) {
      sequence.writeValue(value);
    }

    byte[] der = new DerOutputStream().writeValue(new DerValue(Tag.Sequence, sequence)).toByteArray();
    return PEM.PKCS_8_PRIVATE_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n" + PEM.PKCS_8_PRIVATE_KEY_SUFFIX;
  }

  private String spki(byte[] algorithmIdentifier, byte[] bitString) throws Exception {
    byte[] der = new DerOutputStream()
        .writeValue(new DerValue(Tag.Sequence, new DerOutputStream()
            .writeValue(new DerValue(Tag.Sequence, algorithmIdentifier))
            .writeValue(new DerValue(Tag.BitString, bitString))))
        .toByteArray();
    return PEM.X509_PUBLIC_KEY_PREFIX + "\n" + Base64.getMimeEncoder().encodeToString(der) + "\n" + PEM.X509_PUBLIC_KEY_SUFFIX;
  }

  private static class NonExtractablePrivateKey implements PrivateKey, AsymmetricKey {
    private final NamedParameterSpec spec;

    private NonExtractablePrivateKey(NamedParameterSpec spec) {
      this.spec = spec;
    }

    @Override
    public String getAlgorithm() {
      return "ML-DSA";
    }

    @Override
    public byte[] getEncoded() {
      return null;
    }

    @Override
    public String getFormat() {
      return null;
    }

    @Override
    public AlgorithmParameterSpec getParams() {
      return spec;
    }
  }

  private static class NonExtractablePublicKey implements PublicKey, AsymmetricKey {
    private final NamedParameterSpec spec;

    private NonExtractablePublicKey(NamedParameterSpec spec) {
      this.spec = spec;
    }

    @Override
    public String getAlgorithm() {
      return "ML-DSA";
    }

    @Override
    public byte[] getEncoded() {
      return null;
    }

    @Override
    public String getFormat() {
      return null;
    }

    @Override
    public AlgorithmParameterSpec getParams() {
      return spec;
    }
  }
}
