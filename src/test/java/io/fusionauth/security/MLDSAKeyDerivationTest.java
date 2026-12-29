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

package io.fusionauth.security;

import org.testng.annotations.DataProvider;
import org.testng.annotations.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyPairGeneratorSpi;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.HexFormat;
import java.util.UUID;

import static org.testng.Assert.assertEquals;
import static org.testng.Assert.assertThrows;
import static org.testng.Assert.expectThrows;
import static org.testng.Assert.assertTrue;

/**
 * Tests the checks made when deriving an ML-DSA key pair from the seed, using a provider whose key pair generator delegates
 * to the default ML-DSA key pair generator, but may misbehave.
 */
public class MLDSAKeyDerivationTest {
  @DataProvider(name = "misbehaving")
  public Object[][] misbehaving() {
    return new Object[][]{
        {Behavior.NoRead, "read [0] times"},
        {Behavior.TwoReads, "unexpected amount of random data"},
        {Behavior.WrongLength, "unexpected amount of random data"},
        {Behavior.GenerateSeed, "requested [32] seed bytes"},
        {Behavior.SetSeed, "attempted to reseed"},
        {Behavior.WrongKey, "known answer test"}
    };
  }

  @Test
  public void conforming_provider() throws Exception {
    // A provider that implements FIPS 204 key generation as specified derives the same key pair from the seed as the default
    // provider.
    byte[] seed = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    for (String parameterSet : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
      KeyPair expected = KeyUtils.deriveMLDSAKeyPairFromSeed(seed, parameterSet);
      KeyPair actual = KeyUtils.deriveMLDSAKeyPairFromSeed(seed, parameterSet, new TestProvider(Behavior.Conforming));
      assertEquals(actual.getPublic().getEncoded(), expected.getPublic().getEncoded(), parameterSet);
    }
  }

  @Test(dataProvider = "misbehaving")
  public void misbehaving_provider(Behavior behavior, String message) {
    // A provider that does not read the seed exactly once as its only randomness, or does not derive the expected key from it,
    // is rejected rather than producing a key pair that does not belong to the seed. The known answer test runs before the
    // provider is used, so each behavior fails there.
    IllegalStateException e = expectThrows(IllegalStateException.class,
        () -> KeyUtils.deriveMLDSAKeyPairFromSeed(new byte[32], "ML-DSA-44", new TestProvider(behavior)));
    assertTrue(e.getMessage().contains(message), e.getMessage());
  }

  @Test
  public void rfc9964_zero_seed() throws Exception {
    // The all-zero seed derives the RFC 9964 Appendix A example public key for each parameter set.
    String[][] expected = {
        {"ML-DSA-44", "eb4e7302842153b0fa19e8620739ad258af4929c26dd89079a7ec7d4282208e1"},
        {"ML-DSA-65", "085ba380ff386dd52e42349c6eb88489d6058ea541a4e3fb0dce9a3fd1f7a911"},
        {"ML-DSA-87", "1d4a461707fc50a7ec93a9c02454778a8b82321ca460eea345e7bbfaff38a3aa"}
    };

    for (String[] e : expected) {
      byte[] publicKey = KeyUtils.getMLDSAPublicKeyBytes(KeyUtils.deriveMLDSAKeyPairFromSeed(new byte[32], e[0]).getPublic());
      assertEquals(HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(publicKey)), e[1], e[0]);
    }
  }

  @Test
  public void seed_and_parameter_set() {
    // A missing seed, a seed that is not 32 bytes, or an unknown parameter set is rejected before a key pair is generated.
    assertThrows(IllegalArgumentException.class, () -> KeyUtils.deriveMLDSAKeyPairFromSeed(null, "ML-DSA-44"));
    assertThrows(IllegalArgumentException.class, () -> KeyUtils.deriveMLDSAKeyPairFromSeed(new byte[31], "ML-DSA-44"));
    assertThrows(IllegalArgumentException.class, () -> KeyUtils.deriveMLDSAKeyPairFromSeed(new byte[33], "ML-DSA-44"));
    assertThrows(IllegalArgumentException.class, () -> KeyUtils.deriveMLDSAKeyPairFromSeed(new byte[32], "ML-DSA-99"));
  }

  public enum Behavior {
    Conforming,
    NoRead,
    TwoReads,
    WrongLength,
    GenerateSeed,
    SetSeed,
    WrongKey
  }

  private static class TestKeyPairGenerator extends KeyPairGeneratorSpi {
    private final Behavior behavior;

    private final String parameterSet;

    private AlgorithmParameterSpec params;

    private SecureRandom random;

    private TestKeyPairGenerator(String parameterSet, Behavior behavior) {
      this.parameterSet = parameterSet;
      this.behavior = behavior;
    }

    @Override
    public KeyPair generateKeyPair() {
      try {
        switch (behavior) {
          case NoRead -> {
            // Uses its own source of randomness
            return KeyPairGenerator.getInstance(parameterSet).generateKeyPair();
          }
          case TwoReads -> {
            random.nextBytes(new byte[32]);
            random.nextBytes(new byte[32]);
          }
          case WrongLength -> random.nextBytes(new byte[64]);
          case GenerateSeed -> random.generateSeed(32);
          case SetSeed -> random.setSeed(new byte[]{1});
          case WrongKey -> {
            // Reads the seed once, but does not use it as FIPS 204 specifies
            byte[] seed = new byte[32];
            random.nextBytes(seed);
            seed[0] ^= 0x01;
            return KeyUtils.deriveMLDSAKeyPairFromSeed(seed, parameterSet);
          }
          default -> {
          }
        }

        KeyPairGenerator delegate = KeyPairGenerator.getInstance(parameterSet);
        delegate.initialize(params, random);
        return delegate.generateKeyPair();
      } catch (RuntimeException e) {
        throw e;
      } catch (Exception e) {
        throw new IllegalStateException(e);
      }
    }

    @Override
    public void initialize(int keysize, SecureRandom random) {
      throw new UnsupportedOperationException();
    }

    @Override
    public void initialize(AlgorithmParameterSpec params, SecureRandom random) {
      this.params = params;
      this.random = random;
    }
  }

  private static class TestProvider extends Provider {
    TestProvider(Behavior behavior) {
      // A unique name so that the known answer test runs for each provider
      super("MLDSATest-" + behavior + "-" + UUID.randomUUID(), "1.0", "ML-DSA key derivation test provider");
      for (String parameterSet : new String[]{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}) {
        putService(new Service(this, "KeyPairGenerator", parameterSet, TestKeyPairGenerator.class.getName(), null, null) {
          @Override
          public Object newInstance(Object constructorParameter) {
            return new TestKeyPairGenerator(parameterSet, behavior);
          }
        });
      }
    }
  }
}
