// <copyright file="AesCbcTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Internal;
using Lucinda.Providers;
using Lucinda.Symmetric;
using System.Security.Cryptography;
using Xunit;

namespace Lucinda.Tests.Providers
{
    /// <summary>
    /// AES comes from .NET, and in the browser from BouncyCastle. Both have to give the same results.
    /// </summary>
    public class AesCbcTests
    {
        [Fact]
        public void BouncyCastle_IsOnlyUsedWhereDotNetHasNoAes()
        {
            Assert.Equal(OperatingSystem.IsBrowser(), DotNetCryptoProvider.Instance.GetAesCbc() == null);
            Assert.Equal(OperatingSystem.IsBrowser(), BouncyCastleCryptoProvider.Instance.GetAesCbc() != null);
        }

        // NIST SP 800-38A, sections F.2.1, F.2.3 and F.2.5. The padding adds a block that is not in the publication.
        [Theory]
        [InlineData(
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7")]
        [InlineData(
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd")]
        [InlineData(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b")]
        public void EveryImplementation_MatchesTheNistVectors(string key, string expected)
        {
            byte[] iv = Convert.FromHexString("000102030405060708090a0b0c0d0e0f");
            byte[] plaintext = Convert.FromHexString(
                "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51" +
                "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
            foreach (IAesCbc cipher in Implementations())
            {
                byte[] ciphertext = cipher.Encrypt(Convert.FromHexString(key), iv, plaintext);
                Assert.Equal(80, ciphertext.Length);
                Assert.Equal(expected, Convert.ToHexString(ciphertext, 0, 64).ToLowerInvariant());
                Assert.Equal(plaintext, cipher.Decrypt(Convert.FromHexString(key), iv, ciphertext));
            }
        }

        [Fact]
        public void BothImplementations_GiveTheSameResult()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), ".NET has no AES in the browser.");
            Random random = new(1);
            for (int length = 0; length <= 100; length++)
            {
                byte[] key = new byte[16 + (length % 3 * 8)];
                byte[] iv = new byte[16];
                byte[] plaintext = new byte[length];
                random.NextBytes(key);
                random.NextBytes(iv);
                random.NextBytes(plaintext);
                byte[] ciphertext = DotNetAesCbc.Instance.Encrypt(key, iv, plaintext);
                Assert.Equal(ciphertext, AesCbc.Instance.Encrypt(key, iv, plaintext));
                Assert.Equal(plaintext, AesCbc.Instance.Decrypt(key, iv, ciphertext));
            }
        }

        [Fact]
        public void InvalidInput_IsRejected()
        {
            byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
            foreach (IAesCbc cipher in Implementations())
            {
                byte[] ciphertext = cipher.Encrypt(key, new byte[16], new byte[16]);
                Assert.ThrowsAny<CryptographicException>(() => cipher.Encrypt(new byte[31], new byte[16], [1]));
                Assert.ThrowsAny<CryptographicException>(() => cipher.Encrypt(key, new byte[15], [1]));
                Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(key, new byte[16], ciphertext[..31]));

                // Without the last block the padding is wrong.
                Assert.ThrowsAny<CryptographicException>(() => cipher.Decrypt(key, new byte[16], ciphertext[..16]));
            }
        }

        [Fact]
        public void AesCbcEncryption_CanUseTheProvider()
        {
            byte[] key = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];
            using AesCbcEncryption managed = new(key, cipher: AesCbc.Instance);
            using AesCbcEncryption plain = new(key, useHmac: false, AesCbc.Instance);
            using AesCbcEncryption dotNet = new(key);
            byte[] encrypted = managed.Encrypt([1, 2, 3], [4]).Ok();
            Assert.Equal([1, 2, 3], managed.Decrypt(encrypted, [4]).Ok());
            managed.Decrypt(encrypted, [5]).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal([1, 2, 3], plain.Decrypt(plain.Encrypt([1, 2, 3]).Ok()).Ok());
            if (OperatingSystem.IsBrowser())
            {
                dotNet.Encrypt([1]).Fails(CryptoErrorCode.AlgorithmUnavailable);
                dotNet.Decrypt(encrypted, [4]).Fails(CryptoErrorCode.AlgorithmUnavailable);
            }
            else
            {
                Assert.Equal([1, 2, 3], dotNet.Decrypt(encrypted, [4]).Ok());
            }
        }

        private static IEnumerable<IAesCbc> Implementations()
        {
            return OperatingSystem.IsBrowser() ? [AesCbc.Instance] : [AesCbc.Instance, DotNetAesCbc.Instance];
        }
    }
}
