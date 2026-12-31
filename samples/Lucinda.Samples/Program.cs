// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyDerivation;
using Lucinda.KeyExchange;
using Lucinda.Signatures;
using Lucinda.Symmetric;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda.Samples
{
    /// <summary>
    /// Shows encryption for a recipient, and the building blocks.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            HybridEncryption();
            SignedEncryption();
            SymmetricEncryption();
            PasswordEncryption();
            Signatures();
            KeyExchange();
            ErrorHandling();
        }

        private static void HybridEncryption()
        {
            SampleProvider.Title("Encryption for a recipient (ECDH P-384 + ML-KEM-1024)");
            EndToEndEncryption e2ee = Create();
            using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().OrThrow();
            byte[] encrypted = e2ee.EncryptMessage("Hello, Bob!", bob.PublicKey).OrThrow();
            Console.WriteLine($"Public key: {bob.PublicKey.Length} bytes, message: {encrypted.Length} bytes");
            Console.WriteLine($"Decrypted:  {e2ee.DecryptMessage(encrypted, bob.PrivateKey).OrThrow()}");
        }

        private static void SignedEncryption()
        {
            SampleProvider.Title("Encryption with proof of the sender (ECDSA P-384 + ML-DSA-87)");
            EndToEndEncryption e2ee = Create();
            using AsymmetricKeyPair bob = e2ee.GenerateKeyPair().OrThrow();
            using AsymmetricKeyPair alice = e2ee.GenerateSigningKeyPair().OrThrow();
            using AsymmetricKeyPair mallory = e2ee.GenerateSigningKeyPair().OrThrow();
            byte[] message = e2ee.EncryptAndSign("From Alice"u8.ToArray(), bob.PublicKey, alice.PrivateKey).OrThrow();
            Console.WriteLine($"From Alice:   {Encoding.UTF8.GetString(e2ee.DecryptAndVerify(message, bob.PrivateKey, alice.PublicKey).OrThrow())}");
            Console.WriteLine($"From Mallory: {e2ee.DecryptAndVerify(message, bob.PrivateKey, mallory.PublicKey).Error}");
        }

        private static void SymmetricEncryption()
        {
            SampleProvider.Title("AES-GCM");
            using AesGcmEncryption aes = new(256);
            byte[] encrypted = aes.Encrypt("Sensitive data"u8.ToArray(), associatedData: "header"u8.ToArray()).OrThrow();
            Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(aes.Decrypt(encrypted, "header"u8.ToArray()).OrThrow())}");
        }

        private static void PasswordEncryption()
        {
            SampleProvider.Title("Encryption with a password (PBKDF2)");
            using Pbkdf2KeyDerivation pbkdf2 = new();
            (byte[] key, byte[] salt) = pbkdf2.DeriveKeyWithDefaults("correct horse battery staple").OrThrow();
            using AesGcmEncryption aes = new(key);
            byte[] encrypted = aes.Encrypt("Diary"u8.ToArray()).OrThrow();
            CryptoHelpers.SecureClear(key);

            byte[] sameKey = pbkdf2.DeriveKeyWithDefaults("correct horse battery staple", salt).OrThrow().Key;
            using AesGcmEncryption later = new(sameKey);
            Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(later.Decrypt(encrypted).OrThrow())}");
        }

        private static void Signatures()
        {
            SampleProvider.Title("ECDSA");
            using EcdsaSignature signer = new();
            byte[] signature = signer.Sign("Contract"u8.ToArray()).OrThrow();
            using EcdsaSignature verifier = new();
            verifier.ImportPublicKey(signer.ExportPublicKey(KeyFormat.Pem).OrThrow(), KeyFormat.Pem).OrThrow();
            Console.WriteLine($"{signer.AlgorithmName}: {verifier.Verify("Contract"u8.ToArray(), signature).OrThrow()}");
        }

        private static void KeyExchange()
        {
            SampleProvider.Title("ECDH");
            using EcdhKeyExchange alice = new();
            using EcdhKeyExchange bob = new();
            byte[] first = alice.DeriveKey(bob.GetPublicKey().OrThrow(), info: "chat"u8.ToArray()).OrThrow();
            byte[] second = bob.DeriveKey(alice.GetPublicKey().OrThrow(), info: "chat"u8.ToArray()).OrThrow();
            Console.WriteLine($"Same key on both sides: {CryptoHelpers.ConstantTimeEquals(first, second)}");
        }

        private static void ErrorHandling()
        {
            SampleProvider.Title("Error handling");
            using AesGcmEncryption aes = new();
            CryptoResult<byte[]> result = aes.Decrypt(new byte[40]);
            Console.WriteLine(result.ErrorCode == CryptoErrorCode.AuthenticationFailed ? "The data was changed." : result.Error);
            Console.WriteLine(result.Match(data => $"{data.Length} bytes", error => error));
        }

        private static EndToEndEncryption Create()
        {
            return new EndToEndEncryption(new EndToEndEncryptionOptions { CryptoProvider = SampleProvider.Current });
        }
    }
}
