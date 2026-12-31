// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Text;

namespace Lucinda.Samples.GroupMessaging.PerRecipient
{
    /// <summary>
    /// The simplest way to write to several people: encrypt and sign the message once per recipient. It needs no sessions, but has
    /// no forward secrecy, and the size grows with the number of recipients.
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

            SampleProvider.Title("One encrypted copy per recipient");
            byte[] text = Encoding.UTF8.GetBytes("The meeting starts at nine.");
            Dictionary<string, byte[]> copies = recipients.ToDictionary(
                pair => pair.Key,
                pair => e2ee.EncryptAndSign(text, pair.Value.PublicKey, sender.PrivateKey).OrThrow());
            Console.WriteLine($"{copies.Count} copies, {copies.Values.Sum(copy => copy.Length)} bytes");

            foreach ((string name, byte[] copy) in copies)
            {
                byte[] received = e2ee.DecryptAndVerify(copy, recipients[name].PrivateKey, sender.PublicKey).OrThrow();
                Console.WriteLine($"{name}: {Encoding.UTF8.GetString(received)}");
            }

            Console.WriteLine($"carol with the copy for bob: {e2ee.DecryptAndVerify(copies["bob"], recipients["carol"].PrivateKey, sender.PublicKey).ErrorCode}");
            foreach (AsymmetricKeyPair pair in recipients.Values)
            {
                pair.Dispose();
            }
        }
    }
}
