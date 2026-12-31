// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyDerivation;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Lucinda.Utilities;
using System.Diagnostics;
using System.Runtime.InteropServices.JavaScript;
using System.Runtime.Versioning;

[assembly: SupportedOSPlatform("browser")]

namespace Lucinda.Samples.Browser
{
    /// <summary>
    /// A conversation in the browser that survives a reload of the page. The browser needs the Lucinda.BouncyCastle package, because it
    /// does not offer AES, elliptic curves or ML-KEM to .NET.
    /// </summary>
    internal static partial class Program
    {
        private static async Task Main()
        {
            SampleProvider.Title("Alice opens her encrypted storage with her password");
            Stopwatch watch = Stopwatch.StartNew();
            BrowserStorage storage = new("alice/");
            if (!storage.SessionExists("salt").OrThrow())
            {
                storage.StoreSession("salt", SecureRandom.GenerateSalt(16)).OrThrow();
            }

            byte[] storageKey = await DeriveStorageKeyAsync("correct horse battery staple", storage.LoadSession("salt").OrThrow());
            Console.WriteLine($"{Pbkdf2KeyDerivation.DefaultIterations} iterations in {watch.ElapsedMilliseconds} ms");

            foreach (CipherSuite suite in new[] { CipherSuite.P384MLKem1024, CipherSuite.X25519MLKem768 })
            {
                SampleProvider.Title($"A conversation with {suite}");
                BrowserStorage suiteStorage = new($"alice/{suite}/");
                SecureMessaging alice = Open(suite, suiteStorage, storageKey);
                using SecureMessaging bob = Open(suite);
                Measure("Alice creates her identity", () => alice.CreateIdentity());
                bob.CreateIdentity().OrThrow();
                PreKeyBundle bundle = Measure("Bob creates a bundle", () => bob.CreatePreKeyBundle());
                Measure("Alice starts a session", () => alice.InitializeSession("bob", bundle));
                byte[] message = Measure("Alice encrypts her first message", () => alice.SendMessage("bob", "Hello from the browser!"));
                Console.WriteLine($"Bob reads: {Measure("Bob decrypts it", () => bob.ReceiveMessage("alice", message))}");

                // The page is loaded again.
                alice.Dispose();
                using SecureMessaging reopened = Open(suite, suiteStorage, storageKey);
                byte[] answer = Measure("Bob answers", () => bob.SendMessage("alice", "Hello Alice!"));
                Console.WriteLine($"Alice reads after a reload: {Measure("Alice decrypts it", () => reopened.ReceiveMessage("bob", answer))}");
            }

            foreach (string name in storage.GetAllSessionIds().OrThrow())
            {
                storage.DeleteSession(name).OrThrow();
            }
        }

        private static async Task<byte[]> DeriveStorageKeyAsync(string password, byte[] salt)
        {
            return Convert.FromBase64String(
                await DeriveKeyAsync(password, Convert.ToBase64String(salt), Pbkdf2KeyDerivation.DefaultIterations));
        }

        private static SecureMessaging Open(CipherSuite suite, ISessionStorage? storage = null, byte[]? storageKey = null)
        {
            return new SecureMessaging(new SecureMessagingOptions
            {
                Suite = suite,
                CryptoProvider = SampleProvider.Current,
                SessionStorage = storage,
                StorageKey = storageKey,
            });
        }

        private static T Measure<T>(string what, Func<CryptoResult<T>> action)
        {
            Stopwatch watch = Stopwatch.StartNew();
            T result = action().OrThrow();
            Console.WriteLine($"{what}: {watch.ElapsedMilliseconds} ms");
            return result;
        }

        [JSImport("deriveKey", "main.js")]
        private static partial Task<string> DeriveKeyAsync(string password, string salt, int iterations);
    }
}
