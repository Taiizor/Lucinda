// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Symmetric;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda.Samples.GroupMessaging.Hybrid
{
    /// <summary>
    /// A large file for several people: the content is encrypted once with a random key, and only this key is encrypted for each
    /// recipient. Like encryption per recipient this has no forward secrecy.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            EndToEndEncryption e2ee = new(new EndToEndEncryptionOptions { CryptoProvider = SampleProvider.Current });
            using AsymmetricKeyPair sender = e2ee.GenerateSigningKeyPair().OrThrow();
            Dictionary<string, AsymmetricKeyPair> recipients = new[] { "bob", "carol", "dave" }
                .ToDictionary(name => name, _ => e2ee.GenerateKeyPair().OrThrow());
            byte[] file = SecureRandom.GenerateBytes(5_000_000);

            SampleProvider.Title("The file is encrypted once, its key once per recipient");
            byte[] fileKey = SecureRandom.GenerateKey(256);
            using AesGcmEncryption fileCipher = new(fileKey);
            byte[] encryptedFile = fileCipher.Encrypt(file).OrThrow();

            // The hash of the file is signed together with its key, so nobody with the key can exchange the file.
            byte[] content = CryptoHelpers.Concatenate(fileKey, CryptoHelpers.ComputeSha512(encryptedFile));
            Dictionary<string, byte[]> keys = recipients.ToDictionary(
                pair => pair.Key,
                pair => e2ee.EncryptAndSign(content, pair.Value.PublicKey, sender.PrivateKey).OrThrow());
            Console.WriteLine($"File: {encryptedFile.Length} bytes, keys: {keys.Values.Sum(key => key.Length)} bytes");

            foreach ((string name, byte[] encryptedKey) in keys)
            {
                byte[] opened = e2ee.DecryptAndVerify(encryptedKey, recipients[name].PrivateKey, sender.PublicKey).OrThrow();
                bool authentic = CryptoHelpers.ConstantTimeEquals(opened[32..], CryptoHelpers.ComputeSha512(encryptedFile));
                using AesGcmEncryption cipher = new(opened[..32]);
                Console.WriteLine($"{name}: {authentic && cipher.Decrypt(encryptedFile).OrThrow().SequenceEqual(file)}");
            }

            foreach (AsymmetricKeyPair pair in recipients.Values)
            {
                pair.Dispose();
            }
        }
    }
}
