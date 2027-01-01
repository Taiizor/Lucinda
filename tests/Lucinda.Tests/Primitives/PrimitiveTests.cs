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

        /// <summary>The AES implementation that the browser needs, or <c>null</c> elsewhere.</summary>
        private static readonly IAesCbc? Cipher = TestSetup.DefaultProvider.GetAesCbc();

        [Theory]
        [InlineData(128)]
        [InlineData(192)]
        [InlineData(256)]
        public void AesCbc_WithHmac_ProtectsDataAndAssociatedData(int keySize)
        {
            using AesCbcEncryption aes = new(keySize, cipher: Cipher);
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
            using AesCbcEncryption aes = new(cipher: Cipher);
            byte[] encrypted = aes.Encrypt(new byte[40], new byte[16]).Ok();
            byte[] shortened = [.. encrypted[..^48], .. encrypted[^32..]];
            aes.Decrypt(shortened, [.. encrypted[^48..^32], .. new byte[16]]).Fails(CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void AesCbc_WithoutHmac_IsPlainCbc()
        {
            byte[] key = SecureRandom.GenerateKey(256);
            using AesCbcEncryption cbc = new(key, useHmac: false, Cipher);
            byte[] encrypted = cbc.Encrypt(Data).Ok();
            if (!OperatingSystem.IsBrowser())
            {
                using Aes aes = Aes.Create();
                aes.Key = key;
                Assert.Equal(Data, aes.DecryptCbc(encrypted.AsSpan(16), encrypted.AsSpan(0, 16)));
            }

            Assert.Equal(Data, cbc.Decrypt(encrypted).Ok());

            // Without HMAC nothing would protect the associated data.
            cbc.Encrypt(Data, [1]).Fails(CryptoErrorCode.InvalidArgument);
            cbc.Decrypt(encrypted, [1]).Fails(CryptoErrorCode.InvalidArgument);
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
                    StorageKey = Messaging.MessagingUser.StorageKey,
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

        [Fact]
        public void FileStorage_ReplacesRecordsInLongPaths()
        {
            string root = Path.Combine(Path.GetTempPath(), "lucinda-" + Guid.NewGuid().ToString("N"));
            string directory = Path.Combine(root, new string('a', 120), new string('b', 120));
            try
            {
                Directory.CreateDirectory(directory);
                FileSessionStorage storage = new(directory);
                storage.StoreSession("record", [1]).Ok();
                storage.StoreSession("record", [2, 3]).Ok();
                Assert.Equal([2, 3], storage.LoadSession("record").Ok());
                Assert.Single(Directory.GetFiles(directory));

                // A directory is in the way, so the record cannot be stored.
                Directory.CreateDirectory(Path.Combine(directory, Path.GetFileName(Directory.GetFiles(directory)[0]).Replace("record", "blocked", StringComparison.Ordinal)));
                Assert.True(storage.StoreSession("blocked", [1]).IsFailure);
            }
            finally
            {
                Directory.Delete(root, recursive: true);
            }
        }
    }
}
