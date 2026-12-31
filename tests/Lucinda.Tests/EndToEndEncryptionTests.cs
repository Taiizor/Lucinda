// <copyright file="EndToEndEncryptionTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests
{
    public class EndToEndEncryptionTests
    {
        private static readonly byte[] Data = "The quick brown fox"u8.ToArray();

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void EncryptAndDecrypt_Work(CipherSuite suite, string provider)
        {
            EndToEndEncryption e2ee = Create(suite, provider);
            using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().Ok();
            using AsymmetricKeyPair eve = e2ee.GenerateKeyPair().Ok();
            byte[] encrypted = e2ee.EncryptMessage("Merhaba dünya", bob.PublicKey).Ok();
            Assert.Equal("Merhaba dünya", e2ee.DecryptMessage(encrypted, bob.PrivateKey).Ok());
            e2ee.DecryptMessage(encrypted, eve.PrivateKey).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.NotEqual(encrypted, e2ee.EncryptMessage("Merhaba dünya", bob.PublicKey).Ok());
            Assert.Empty(e2ee.DecryptData(e2ee.EncryptData([], bob.PublicKey).Ok(), bob.PrivateKey).Ok());
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void EveryByte_IsAuthenticated(CipherSuite suite, string provider)
        {
            EndToEndEncryption e2ee = Create(suite, provider);
            using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().Ok();
            byte[] encrypted = e2ee.EncryptData(Data, bob.PublicKey, [1, 2]).Ok();
            int step = Math.Max(1, encrypted.Length / 100);
            for (int position = 0; position < encrypted.Length; position += step)
            {
                byte[] forged = [.. encrypted];
                forged[position] ^= 0x10;
                Assert.True(e2ee.DecryptData(forged, bob.PrivateKey, [1, 2]).IsFailure, $"Byte {position} is not protected.");
            }

            e2ee.DecryptData(encrypted, bob.PrivateKey).Fails(CryptoErrorCode.AuthenticationFailed);
            e2ee.DecryptData(encrypted, bob.PrivateKey, [1]).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal(Data, e2ee.DecryptData(encrypted, bob.PrivateKey, [1, 2]).Ok());
        }

        [Fact]
        public void Providers_ReadEachOthersMessages()
        {
            Assert.SkipUnless(DotNetCryptoProvider.IsPostQuantumSupported, "The platform has no ML-KEM.");
            EndToEndEncryption native = Create(CipherSuite.P384MLKem1024, TestSetup.Native);
            EndToEndEncryption managed = Create(CipherSuite.P384MLKem1024, TestSetup.Managed);
            foreach ((EndToEndEncryption a, EndToEndEncryption b) in new[] { (native, managed), (managed, native) })
            {
                using AsymmetricKeyPair recipient = a.GenerateKeyPair().Ok();
                using AsymmetricKeyPair sender = b.GenerateSigningKeyPair().Ok();
                byte[] message = b.EncryptAndSign(Data, recipient.PublicKey, sender.PrivateKey).Ok();
                Assert.Equal(Data, a.DecryptAndVerify(message, recipient.PrivateKey, sender.PublicKey).Ok());

                // Private keys can move to the other implementation as well.
                Assert.Equal(Data, b.DecryptAndVerify(message, recipient.PrivateKey, sender.PublicKey).Ok());
                Assert.True(b.VerifySignature(Data, a.SignData(Data, sender.PrivateKey).Ok(), sender.PublicKey).Ok());
            }
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Signatures_NeedEveryPart(CipherSuite suite, string provider)
        {
            EndToEndEncryption e2ee = Create(suite, provider);
            using AsymmetricKeyPair alice = e2ee.GenerateSigningKeyPair().Ok();
            using AsymmetricKeyPair eve = e2ee.GenerateSigningKeyPair().Ok();
            byte[] signature = e2ee.SignData(Data, alice.PrivateKey).Ok();
            Assert.True(e2ee.VerifySignature(Data, signature, alice.PublicKey).Ok());
            Assert.False(e2ee.VerifySignature([.. Data, 0], signature, alice.PublicKey).Ok());
            Assert.False(e2ee.VerifySignature(Data, signature, eve.PublicKey).Ok());

            // The first bytes belong to the classical signature, the last ones to the post-quantum signature.
            foreach (int position in new[] { 0, 40, signature.Length - 1 })
            {
                byte[] forged = [.. signature];
                forged[position] ^= 1;
                Assert.False(e2ee.VerifySignature(Data, forged, alice.PublicKey).Ok());
            }

            Assert.False(e2ee.VerifySignature(Data, signature[..^1], alice.PublicKey).Ok());
        }

        [Fact]
        public void SignedMessage_BindsSenderAndRecipient()
        {
            EndToEndEncryption e2ee = Create(CipherSuite.P384MLKem1024, null);
            using AsymmetricKeyPair alice = e2ee.GenerateSigningKeyPair().Ok();
            using AsymmetricKeyPair mallory = e2ee.GenerateSigningKeyPair().Ok();
            using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().Ok();
            byte[] message = e2ee.EncryptAndSign(Data, bob.PublicKey, alice.PrivateKey, [7]).Ok();
            Assert.Equal(Data, e2ee.DecryptAndVerify(message, bob.PrivateKey, alice.PublicKey, [7]).Ok());
            e2ee.DecryptAndVerify(message, bob.PrivateKey, mallory.PublicKey, [7]).Fails(CryptoErrorCode.AuthenticationFailed);
            e2ee.DecryptAndVerify(message, bob.PrivateKey, alice.PublicKey).Fails(CryptoErrorCode.AuthenticationFailed);

            // Signed and unsigned messages are different things.
            e2ee.DecryptData(message, bob.PrivateKey, [7]).Fails(CryptoErrorCode.InvalidFormat);
            byte[] unsigned = e2ee.EncryptData(Data, bob.PublicKey).Ok();
            e2ee.DecryptAndVerify(unsigned, bob.PrivateKey, alice.PublicKey).Fails(CryptoErrorCode.InvalidFormat);
        }

        [Fact]
        public void KeysOfAnotherKindOrSuite_AreRejected()
        {
            EndToEndEncryption e2ee = Create(CipherSuite.P384MLKem1024, null);
            EndToEndEncryption classical = Create(CipherSuite.ClassicalP384, null);
            using AsymmetricKeyPair encryption = e2ee.GenerateKeyPair().Ok();
            using AsymmetricKeyPair signing = e2ee.GenerateSigningKeyPair().Ok();
            e2ee.EncryptData(Data, signing.PublicKey).Fails(CryptoErrorCode.InvalidFormat);
            e2ee.EncryptData(Data, encryption.PrivateKey).Fails(CryptoErrorCode.InvalidFormat);
            e2ee.SignData(Data, encryption.PrivateKey).Fails(CryptoErrorCode.InvalidFormat);
            classical.EncryptData(Data, encryption.PublicKey).Fails(CryptoErrorCode.InvalidFormat);
            e2ee.EncryptData(null!, encryption.PublicKey).Fails(CryptoErrorCode.InvalidArgument);
            e2ee.EncryptData(Data, null!).Fails(CryptoErrorCode.InvalidArgument);
            e2ee.EncryptMessage(null!, encryption.PublicKey).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void DeriveKeyFromPassword_IsRepeatable()
        {
            (byte[] key, byte[] salt) = EndToEndEncryption.DeriveKeyFromPassword("password").Ok();
            Assert.Equal(key, EndToEndEncryption.DeriveKeyFromPassword("password", salt).Ok().Key);
            Assert.NotEqual(key, EndToEndEncryption.DeriveKeyFromPassword("password").Ok().Key);
            Assert.Equal(32, key.Length);
        }

        private static EndToEndEncryption Create(CipherSuite suite, string? provider)
        {
            return new EndToEndEncryption(new EndToEndEncryptionOptions
            {
                Suite = suite,
                CryptoProvider = provider == null ? TestSetup.DefaultProvider : TestSetup.Provider(provider),
            });
        }
    }
}
