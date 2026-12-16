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

package io.fusionauth.jwt;

import io.fusionauth.jwt.domain.JWT;
import io.fusionauth.jwt.domain.KeyPair;
import io.fusionauth.jwt.ec.ECSigner;
import io.fusionauth.jwt.ec.ECVerifier;
import io.fusionauth.jwt.ed.EdDSASigner;
import io.fusionauth.jwt.ed.EdDSAVerifier;
import io.fusionauth.jwt.hmac.HMACSigner;
import io.fusionauth.jwt.hmac.HMACVerifier;
import io.fusionauth.jwt.mldsa.MLDSASigner;
import io.fusionauth.jwt.mldsa.MLDSAVerifier;
import io.fusionauth.jwt.rsa.RSAPSSSigner;
import io.fusionauth.jwt.rsa.RSAPSSVerifier;
import io.fusionauth.jwt.rsa.RSASigner;
import io.fusionauth.jwt.rsa.RSAVerifier;
import org.testng.SkipException;
import org.testng.annotations.BeforeClass;
import org.testng.annotations.Test;

import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static org.testng.Assert.assertEquals;

/**
 * Compares the cost of generating a key pair, signing, and verifying a JWT for each of the supported signature algorithms.
 * <p>
 * This is a measurement and not a pass / fail test, so it is skipped by default to keep the regular test run fast and
 * stable. No timing is asserted, only that every signed JWT can be verified. To run it, set the environment variable
 * <code>JWT_PERF=true</code>, optionally set <code>JWT_PERF_SECONDS</code> to change the measured duration per operation
 * (default 2), and run a single mode so the results are not repeated:
 * <pre>
 *   JWT_PERF=true sb test --jca
 *   JWT_PERF=true sb test --fips
 * </pre>
 * Both the signing and verifying cost include building and parsing the JWT, which is what a caller will experience, and is
 * negligible when compared to the asymmetric algorithms. The signer and verifier are built once.
 *
 * @author Brent Halsey
 */
public class SignaturePerformanceTest extends BaseJWTTest {
  private final List<Result> results = new ArrayList<>();

  private int seconds;

  @BeforeClass
  public void beforeClass() {
    if (!Boolean.parseBoolean(System.getenv("JWT_PERF"))) {
      throw new SkipException("Performance test skipped. Set the environment variable JWT_PERF=true to run it.");
    }

    seconds = Integer.parseInt(System.getenv().getOrDefault("JWT_PERF_SECONDS", "2"));
  }

  @Test
  public void compare() {
    String secret = JWTUtils.generateSHA256_HMACSecret();
    measure("HS256", null, () -> new Pair(HMACSigner.newSHA256Signer(secret), HMACVerifier.newVerifier(secret)));

    measure("RS256 (2048)", JWTUtils::generate2048_RSAKeyPair, null);
    measure("RS256 (3072)", JWTUtils::generate3072_RSAKeyPair, null);
    measure("PS256 (2048)", JWTUtils::generate2048_RSAPSSKeyPair, null);
    measure("ES256", JWTUtils::generate256_ECKeyPair, null);
    measure("ES384", JWTUtils::generate384_ECKeyPair, null);
    measure("ES512", JWTUtils::generate521_ECKeyPair, null);
    measure("Ed25519", JWTUtils::generate_ed25519_EdDSAKeyPair, null);
    measure("Ed448", JWTUtils::generate_ed448_EdDSAKeyPair, null);
    measure("ML-DSA-44", JWTUtils::generate_ML_DSA_44_KeyPair, null);
    measure("ML-DSA-65", JWTUtils::generate_ML_DSA_65_KeyPair, null);
    measure("ML-DSA-87", JWTUtils::generate_ML_DSA_87_KeyPair, null);

    print();
  }

  private Pair build(String name, KeyPair keyPair) {
    if (name.startsWith("RS256")) {
      return new Pair(RSASigner.newSHA256Signer(keyPair.privateKey), RSAVerifier.newVerifier(keyPair.publicKey));
    } else if (name.startsWith("PS256")) {
      return new Pair(RSAPSSSigner.newSHA256Signer(keyPair.privateKey), RSAPSSVerifier.newVerifier(keyPair.publicKey));
    } else if (name.equals("ES256")) {
      return new Pair(ECSigner.newSHA256Signer(keyPair.privateKey), ECVerifier.newVerifier(keyPair.publicKey));
    } else if (name.equals("ES384")) {
      return new Pair(ECSigner.newSHA384Signer(keyPair.privateKey), ECVerifier.newVerifier(keyPair.publicKey));
    } else if (name.equals("ES512")) {
      return new Pair(ECSigner.newSHA512Signer(keyPair.privateKey), ECVerifier.newVerifier(keyPair.publicKey));
    } else if (name.startsWith("Ed")) {
      return new Pair(EdDSASigner.newSigner(keyPair.privateKey), EdDSAVerifier.newVerifier(keyPair.publicKey.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    } else if (name.startsWith("ML-DSA")) {
      return new Pair(MLDSASigner.newSigner(keyPair.privateKey), MLDSAVerifier.newVerifier(keyPair.publicKey));
    }

    throw new IllegalArgumentException("Unexpected algorithm [" + name + "]");
  }

  private JWT buildJWT() {
    return new JWT().setIssuer("www.acme.com")
                    .setIssuedAt(ZonedDateTime.now(ZoneOffset.UTC))
                    .setSubject("f1e33ab3-027f-47c5-bb07-8dd8ab37a2d3")
                    .setExpiration(ZonedDateTime.now(ZoneOffset.UTC).plusMinutes(60));
  }

  private void measure(String name, Supplier<KeyPair> keyPairSupplier, Supplier<Pair> pairSupplier) {
    // Key generation is a single measurement of a few iterations, it is not a hot path and is dominated by randomness and,
    // for RSA, the prime search which has a very high variance.
    double keyGenMillis = Double.NaN;
    Pair pair;
    if (keyPairSupplier != null) {
      KeyPair keyPair = keyPairSupplier.get();
      int iterations = 5;
      long start = System.nanoTime();
      for (int i = 0; i < iterations; i++) {
        keyPair = keyPairSupplier.get();
      }
      keyGenMillis = (System.nanoTime() - start) / 1_000_000d / iterations;
      pair = build(name, keyPair);
    } else {
      pair = pairSupplier.get();
    }

    final Pair p = pair;
    JWT jwt = buildJWT();
    String encoded = JWT.getEncoder().encode(jwt, p.signer);

    // Sanity check, the JWT must verify. Verifying also proves the benchmark isn't measuring a failure path.
    assertEquals(JWT.getDecoder().decode(encoded, p.verifier).subject, jwt.subject);

    double signOps = opsPerSecond(() -> JWT.getEncoder().encode(jwt, p.signer));
    double verifyOps = opsPerSecond(() -> JWT.getDecoder().decode(encoded, p.verifier));

    String[] parts = encoded.split("\\.");
    results.add(new Result(name, keyGenMillis, signOps, verifyOps, parts[2].length(), encoded.length()));
  }

  private double opsPerSecond(Runnable runnable) {
    // Warm up the JIT first, the first iterations are not representative.
    long warmupEnd = System.nanoTime() + (long) (seconds * 1_000_000_000L / 2);
    while (System.nanoTime() < warmupEnd) {
      runnable.run();
    }

    long operations = 0;
    long start = System.nanoTime();
    long end = start + seconds * 1_000_000_000L;
    long now;
    do {
      runnable.run();
      operations++;
      now = System.nanoTime();
    } while (now < end);

    return operations / ((now - start) / 1_000_000_000d);
  }

  private void print() {
    StringBuilder sb = new StringBuilder();
    sb.append(String.format("%nSignature performance, provider [%s], %d second(s) per measurement, single thread%n",
        java.security.Security.getProviders()[0].getName(), seconds));
    sb.append(String.format("%-14s %12s %12s %12s %12s %12s %12s%n", "Algorithm", "KeyGen (ms)", "Sign (op/s)", "Verify (op/s)", "Sign (us)", "Sig (chars)", "JWT (chars)"));
    for (Result r : results) {
      sb.append(String.format("%-14s %12s %12.0f %12.0f %12.1f %12d %12d%n",
          r.name, Double.isNaN(r.keyGenMillis) ? "n/a" : String.format("%.1f", r.keyGenMillis), r.signOps, r.verifyOps, 1_000_000d / r.signOps, r.signatureLength, r.jwtLength));
    }

    System.out.println(sb);
  }

  private record Pair(Signer signer, Verifier verifier) {
  }

  private record Result(String name, double keyGenMillis, double signOps, double verifyOps, int signatureLength, int jwtLength) {
  }
}
