// <copyright file="PrimitiveTests.cs" company="Lucinda">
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
    public class PrimitiveTests
    {
        private static readonly byte[] Data = "The quick brown fox jumps over the lazy dog"u8.ToArray();

        [Theory]
        [InlineData(128)]
        [InlineData(192)]
        [InlineData(256)]
        public void AesCbc_WithHmac_ProtectsDataAndAssociatedData(int keySize)
        {
            using AesCbcEncryption aes = new(keySize);
            byte[] encrypted = aes.Encrypt(Data, [1, 2, 3]).Ok();
            Assert.Equal(Data, aes.Decrypt(encrypted, [1, 2, 3]).Ok());
            aes.Decrypt(encrypted).Fails(CryptoErrorCode.AuthenticationFailed);
            for (int i = 0; i < encrypted.Length; i++)
            {
                byte[] forged = [.. encrypted];
                forged[i] ^= 1;
                aes.Decrypt(forged, [1, 2, 3]).Fails(CryptoErrorCode.AuthenticationFailed);
            }
        }

        [Fact]
        public void AesCbc_KeepsCiphertextAndAssociatedDataApart()
        {
            using AesCbcEncryption aes = new();
            byte[] encrypted = aes.Encrypt(new byte[40], new byte[16]).Ok();
            byte[] shortened = [.. encrypted[..^48], .. encrypted[^32..]];
            aes.Decrypt(shortened, [.. encrypted[^48..^32], .. new byte[16]]).Fails(CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void AesCbc_WithoutHmac_IsPlainCbc()
        {
            byte[] key = SecureRandom.GenerateKey(256);
            using AesCbcEncryption cbc = new(key, useHmac: false);
            byte[] encrypted = cbc.Encrypt(Data).Ok();
            using Aes aes = Aes.Create();
            aes.Key = key;
            Assert.Equal(Data, aes.DecryptCbc(encrypted.AsSpan(16), encrypted.AsSpan(0, 16)));
            Assert.Equal(Data, cbc.Decrypt(encrypted).Ok());

            // Without HMAC nothing would protect the associated data.
            cbc.Encrypt(Data, [1]).Fails(CryptoErrorCode.InvalidArgument);
            cbc.Decrypt(encrypted, [1]).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void AesGcm_HasTheDocumentedFormat()
        {
            byte[] key = SecureRandom.GenerateKey(256);
            using AesGcmEncryption gcm = new(key);
            byte[] encrypted = gcm.Encrypt(Data, [9]).Ok();
            byte[] plaintext = new byte[Data.Length];
            using AesGcm reference = new(key, 16);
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

        [Fact]
        public void Pbkdf2_NeedsASaltAndSeparatesTheInfo()
        {
            using Pbkdf2KeyDerivation pbkdf2 = new();
            pbkdf2.DeriveKey([1], null, null, 32).Fails(CryptoErrorCode.InvalidArgument);
            Assert.NotEqual(pbkdf2.DeriveKey([1], [1, 2], [3], 32).Ok(), pbkdf2.DeriveKey([1], [1], [2, 3], 32).Ok());
        }

        [Fact]
        public void SecureRandom_StaysInRange()
        {
            for (int i = 0; i < 2000; i++)
            {
                Assert.InRange(SecureRandom.GetInt32(), 0, int.MaxValue);
                Assert.InRange(SecureRandom.GetInt32(-3, 4), -3, 3);
                Assert.InRange(SecureRandom.GetInt32(int.MinValue, int.MaxValue), int.MinValue, int.MaxValue - 1);
            }
        }

        [Fact]
        public async Task KeyStorage_CanBeUsedByManyThreads()
        {
            using InMemoryKeyStorage storage = new();
            byte[] key = [.. Enumerable.Repeat((byte)7, 32)];
            await Task.WhenAll(Enumerable.Range(0, 8).Select(worker => Task.Run(() =>
            {
                for (int i = 0; i < 2000; i++)
                {
                    storage.StoreKey("key", key, KeyType.Symmetric).Ok();
                    CryptoResult<byte[]> found = storage.RetrieveKey("key");
                    if (found.IsSuccess)
                    {
                        Assert.Equal(key, found.Value);
                    }

                    if (worker == 0)
                    {
                        storage.DeleteKey("key");
                    }
                }
            })));
            storage.StoreKey("old", key, KeyType.Symmetric).Ok();
            storage.SetKeyExpiration("old", DateTime.UtcNow.AddSeconds(-1)).Ok();
            Assert.True(storage.RetrieveKey("old").IsFailure);
        }

        [Fact]
        public void FileStorage_KeepsConversations()
        {
            string directory = Path.Combine(Path.GetTempPath(), "lucinda-" + Guid.NewGuid().ToString("N"));
            try
            {
                FileSessionStorage storage = new(directory);
                SecureMessagingOptions options = new()
                {
                    CryptoProvider = TestSetup.DefaultProvider,
                    SessionStorage = storage,
                    StorageKey = new byte[32],
                };
                using Messaging.MessagingUser alice = new();
                using (SecureMessaging bob = new(options))
                {
                    bob.CreateIdentity().Ok();
                    alice.Messaging.InitializeSession("bob", bob.CreatePreKeyBundle().Ok()).Ok();
                    bob.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "one").Ok()).Ok();
                }

                using (SecureMessaging bob = new(options))
                {
                    Assert.Equal("two", bob.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "two").Ok()).Ok());
                    bob.ForgetPeer("alice").Ok();
                }

                // The identity, the keys, the used handshakes, the index and the owner.
                Assert.Equal(5, Directory.GetFiles(directory).Length);
                Assert.True(storage.StoreSession("../escape", [1]).IsFailure);
                Assert.True(storage.LoadSession("missing").IsFailure);
                Assert.False(storage.SessionExists("missing").Ok());
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
