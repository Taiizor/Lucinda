// <copyright file="OperatingSystemPrimitiveTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Asymmetric;
using Lucinda.KeyDerivation;
using Lucinda.KeyExchange;
using Lucinda.KeyManagement;
using Lucinda.Signatures;
using Lucinda.Symmetric;
using Lucinda.Utilities;
using System.Security.Cryptography;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Primitives
{
    /// <summary>
    /// Tests of the classes that need an algorithm of the operating system. The browser has none of them.
    /// </summary>
    public class OperatingSystemPrimitiveTests
    {
        private static readonly byte[] Data = "The quick brown fox jumps over the lazy dog"u8.ToArray();

        [Fact]
        public void AesGcm_HasTheDocumentedFormat()
        {
            byte[] key = SecureRandom.GenerateKey(256);
            using AesGcmEncryption gcm = new(key);
            byte[] encrypted = gcm.Encrypt(Data, [9]).Ok();
            byte[] plaintext = new byte[Data.Length];
#if NET8_0_OR_GREATER
            using AesGcm reference = new(key, 16);
#else
            using AesGcm reference = new(key);
#endif
            reference.Decrypt(encrypted.AsSpan(0, 12), encrypted.AsSpan(28), encrypted.AsSpan(12, 16), plaintext, [9]);
            Assert.Equal(Data, plaintext);
        }

        [Theory]
        [InlineData(256)]
        [InlineData(384)]
        [InlineData(521)]
        public void Ecdsa_FollowsTheSizeOfTheImportedKey(int keySize)
        {
            ECCurve curve = keySize switch
            {
                256 => ECCurve.NamedCurves.nistP256,
                384 => ECCurve.NamedCurves.nistP384,
                _ => ECCurve.NamedCurves.nistP521,
            };
            using EcdsaSignature signer = new(curve);
            foreach (KeyFormat[] formats in new KeyFormat[][] { [KeyFormat.SubjectPublicKeyInfo, KeyFormat.Pkcs8], [KeyFormat.Pem, KeyFormat.Pem] })
            {
                using EcdsaSignature imported = new();
                imported.ImportPrivateKey(signer.ExportPrivateKey(formats[1]).Ok(), formats[1]).Ok();
                Assert.Equal(keySize, imported.KeySizeInBits);
                Assert.Equal(signer.AlgorithmName, imported.AlgorithmName);
                using EcdsaSignature verifier = new();
                verifier.ImportPublicKey(signer.ExportPublicKey(formats[0]).Ok(), formats[0]).Ok();
                Assert.True(verifier.Verify(Data, imported.Sign(Data).Ok()).Ok());
                Assert.False(verifier.Verify([1], imported.Sign(Data).Ok()).Ok());
                Assert.True(verifier.Sign(Data).IsFailure);
            }
        }

        [Fact]
        public void Defaults_FollowTheCurrentRecommendations()
        {
            using EcdhKeyExchange ecdh = new();
            using EcdsaSignature ecdsa = new();
            using RsaEncryption rsa = new();
            using RsaSignature rsaSignature = new();
            Assert.Equal(384, ecdh.KeySizeInBits);
            Assert.Equal(384, ecdsa.KeySizeInBits);
            Assert.Equal(3072, rsa.KeySizeInBits);
            Assert.Equal(3072, rsaSignature.KeySizeInBits);
        }

        [Fact]
        public void Ecdh_BothSidesDeriveTheSameKey()
        {
            using EcdhKeyExchange alice = new();
            using EcdhKeyExchange bob = new(ECCurve.NamedCurves.nistP384);
            Assert.Equal(
                alice.DeriveKey(bob.GetPublicKey().Ok(), [1], [2]).Ok(),
                bob.DeriveKey(alice.GetPublicKey().Ok(), [1], [2]).Ok());

            using EcdhKeyExchange imported = new();
            using AsymmetricKeyPair pair = bob.GenerateKeyPair().Ok();
            imported.ImportPrivateKey(pair.PrivateKey, KeyFormat.Pkcs8).Ok();
            Assert.Equal(pair.PublicKey, imported.GetPublicKey().Ok());
            Assert.StartsWith("-----BEGIN PUBLIC KEY-----", Encoding.ASCII.GetString(imported.ExportPublicKey(KeyFormat.Pem).Ok()));
        }

        [Theory]
        [InlineData("SHA1", 214)]
        [InlineData("SHA256", 190)]
        [InlineData("SHA384", 158)]
        [InlineData("SHA512", 126)]
        public void Rsa_KnowsTheLargestPlaintext(string hash, int expected)
        {
            using RsaEncryption rsa = new(2048, RSAEncryptionPadding.CreateOaep(new HashAlgorithmName(hash)));
            Assert.Equal(expected, rsa.GetMaxPlaintextSize());
            byte[] largest = new byte[expected];
            Assert.Equal(largest, rsa.Decrypt(rsa.Encrypt(largest).Ok()).Ok());
            Assert.True(rsa.Encrypt(new byte[expected + 1]).IsFailure);
        }

        [Theory]
        [InlineData(KeyFormat.Pkcs8, KeyFormat.SubjectPublicKeyInfo)]
        [InlineData(KeyFormat.RsaParameters, KeyFormat.RsaParameters)]
        [InlineData(KeyFormat.Pem, KeyFormat.Pem)]
        public void Rsa_KeysCanBeExportedAndImported(KeyFormat privateFormat, KeyFormat publicFormat)
        {
            using RsaEncryption source = new(2048);
            using RsaEncryption recipient = new(2048);
            using RsaEncryption sender = new(2048);
            recipient.ImportPrivateKey(source.ExportPrivateKey(privateFormat).Ok(), privateFormat).Ok();
            sender.ImportPublicKey(source.ExportPublicKey(publicFormat).Ok(), publicFormat).Ok();
            Assert.Equal(Data, recipient.Decrypt(sender.Encrypt(Data).Ok()).Ok());
            Assert.True(sender.Decrypt(new byte[256]).IsFailure);
            Assert.True(sender.ExportPrivateKey(privateFormat).IsFailure);

            using RsaSignature signer = new(2048);
            using RsaSignature verifier = new(2048);
            signer.ImportPrivateKey(source.ExportPrivateKey(KeyFormat.Pem).Ok(), KeyFormat.Pem).Ok();
            verifier.ImportPublicKey(source.ExportPublicKey(KeyFormat.Pem).Ok(), KeyFormat.Pem).Ok();
            Assert.True(verifier.Verify(Data, signer.Sign(Data).Ok()).Ok());
            Assert.True(verifier.ImportPublicKey(source.ExportPrivateKey(KeyFormat.Pem).Ok(), KeyFormat.Pem).IsFailure);
        }

        [Fact]
        public void RsaAesHybrid_RoundTrips()
        {
            using RsaAesHybridEncryption hybrid = new(2048);
            using AsymmetricKeyPair pair = hybrid.GenerateKeyPair().Ok();
            byte[] serialized = hybrid.Encrypt(Data, pair.PublicKey, [5]).Ok().ToBytes();
            HybridEncryptedData parsed = HybridEncryptedData.FromBytes(serialized).Ok();
            Assert.Equal(Data, hybrid.Decrypt(parsed, pair.PrivateKey, [5]).Ok());
            Assert.True(hybrid.Decrypt(parsed, pair.PrivateKey, [6]).IsFailure);
        }
    }
}
