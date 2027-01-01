// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyManagement;
using Lucinda.Providers;
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Samples.SignalProtocol
{
    /// <summary>
    /// What an application needs beyond sending and receiving: storage, changed identities and the choice of a cipher suite.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string directory = Path.Combine(Path.GetTempPath(), $"lucinda-sample-{Guid.NewGuid():N}");
            try
            {
                Storage(directory);
            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

            ChangedIdentity();
            Suites();
        }

        private static void Storage(string directory)
        {
            SampleProvider.Title("Sessions survive a restart");

            // A real application keeps this key in the key store of the operating system.
            byte[] storageKey = RandomNumberGenerator.GetBytes(32);
            SecureMessagingOptions options = new()
            {
                CryptoProvider = SampleProvider.Current,
                SessionStorage = new FileSessionStorage(directory),
                StorageKey = storageKey,
            };

            using SecureMessaging alice = Create();
            using (SecureMessaging bob = new(options))
            {
                bob.CreateIdentity().OrThrow();
                alice.InitializeSession("bob", bob.CreatePreKeyBundle().OrThrow()).OrThrow();
                Console.WriteLine(bob.ReceiveMessage("alice", alice.SendMessage("bob", "Before the restart").OrThrow()).OrThrow());
            }

            using (SecureMessaging bob = new(options))
            {
                Console.WriteLine(bob.ReceiveMessage("alice", alice.SendMessage("bob", "After the restart").OrThrow()).OrThrow());
            }

            Console.WriteLine($"{Directory.GetFiles(directory, "*.session").Length} encrypted files");
        }

        private static void ChangedIdentity()
        {
            SampleProvider.Title("Bob has a new phone, or somebody pretends to be Bob");
            using SecureMessaging alice = Create();
            using SecureMessaging oldPhone = Create();
            using SecureMessaging newPhone = Create();
            alice.InitializeSession("bob", oldPhone.CreatePreKeyBundle().OrThrow()).OrThrow();

            newPhone.InitializeSession("alice", alice.CreatePreKeyBundle().OrThrow()).OrThrow();
            byte[] message = newPhone.SendMessage("alice", "This is my new phone").OrThrow();
            CryptoResult<string> result = alice.ReceiveMessage("bob", message);
            Console.WriteLine($"{result.ErrorCode}: {result.Error}");

            // Alice calls Bob, and both read out the number.
            string number = newPhone.GetSafetyNumber("alice").OrThrow();
            alice.AcceptNewIdentity("bob", number).OrThrow();
            Console.WriteLine(alice.ReceiveMessage("bob", message).OrThrow());
        }

        private static void Suites()
        {
            SampleProvider.Title("Size of a short message in each cipher suite");
            foreach (CipherSuite suite in Enum.GetValues<CipherSuite>())
            {
                SecureMessagingOptions options = new()
                {
                    Suite = suite,
                    CryptoProvider = Lucinda.BouncyCastle.BouncyCastleCryptoProvider.Instance,
                };
                using SecureMessaging alice = new(options);
                using SecureMessaging bob = new(options);
                alice.CreateIdentity().OrThrow();
                bob.CreateIdentity().OrThrow();
                alice.InitializeSession("bob", bob.CreatePreKeyBundle().OrThrow()).OrThrow();
                List<int> sizes = [];
                for (int i = 0; i < 6; i++)
                {
                    byte[] message = alice.SendMessage("bob", "x").OrThrow();
                    sizes.Add(message.Length);
                    bob.ReceiveMessage("alice", message).OrThrow();
                    message = bob.SendMessage("alice", "y").OrThrow();
                    sizes.Add(message.Length);
                    alice.ReceiveMessage("bob", message).OrThrow();
                }

                Console.WriteLine($"{suite,-16} {string.Join(", ", sizes)}");
            }
        }

        private static SecureMessaging Create()
        {
            SecureMessaging messaging = new(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
            messaging.CreateIdentity().OrThrow();
            return messaging;
        }
    }
}
