// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyDerivation;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Lucinda.Storage.Browser;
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
            using IndexedDbSessionStorage settings = await IndexedDbSessionStorage.OpenAsync("alice");
            byte[]? salt = await settings.LoadAsync("salt");
            if (salt == null)
            {
                salt = SecureRandom.GenerateSalt(16);
                await settings.StoreAsync("salt", salt);
            }

            byte[] storageKey = await DeriveStorageKeyAsync("correct horse battery staple", salt);
            Console.WriteLine($"{Pbkdf2KeyDerivation.DefaultIterations} iterations in {watch.ElapsedMilliseconds} ms");

            foreach (CipherSuite suite in new[] { CipherSuite.P384MLKem1024, CipherSuite.X25519MLKem768 })
            {
                SampleProvider.Title($"A conversation with {suite}");
                // Each page load would use the storage of one account only. This sample has one per suite.
                using IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync($"alice-{suite}");
                SecureMessaging alice = await SecureMessaging.OpenAsync(Options(suite, storage, storageKey));
                await using SecureMessaging bob = await SecureMessaging.OpenAsync(Options(suite));
                await Measure("Alice creates her identity", () => alice.CreateIdentityAsync());
                (await bob.CreateIdentityAsync()).OrThrow();
                PreKeyBundle bundle = await Measure("Bob creates a bundle", () => bob.CreatePreKeyBundleAsync());
                await Measure("Alice starts a session", () => alice.InitializeSessionAsync("bob", bundle));
                byte[] message = await Measure("Alice encrypts her first message", () => alice.SendMessageAsync("bob", "Hello from the browser!"));
                Console.WriteLine($"Bob reads: {await Measure("Bob decrypts it", () => bob.ReceiveMessageAsync("alice", message))}");

                // The page is loaded again.
                await alice.DisposeAsync();
                await using SecureMessaging reopened = await SecureMessaging.OpenAsync(Options(suite, storage, storageKey));
                byte[] answer = await Measure("Bob answers", () => bob.SendMessageAsync("alice", "Hello Alice!"));
                Console.WriteLine($"Alice reads after a reload: {await Measure("Alice decrypts it", () => reopened.ReceiveMessageAsync("bob", answer))}");
                foreach (string name in await storage.ListAsync())
                {
                    await storage.DeleteAsync(name);
                }
            }

            await settings.DeleteAsync("salt");
        }

        private static async Task<byte[]> DeriveStorageKeyAsync(string password, byte[] salt)
        {
            return Convert.FromBase64String(
                await DeriveKeyAsync(password, Convert.ToBase64String(salt), Pbkdf2KeyDerivation.DefaultIterations));
        }

        private static SecureMessagingOptions Options(CipherSuite suite, IAsyncSessionStorage? storage = null, byte[]? storageKey = null)
        {
            return new SecureMessagingOptions
            {
                Suite = suite,
                CryptoProvider = SampleProvider.Current,
                AsyncSessionStorage = storage,
                StorageKey = storageKey,
            };
        }

        private static async Task<T> Measure<T>(string what, Func<Task<CryptoResult<T>>> action)
        {
            Stopwatch watch = Stopwatch.StartNew();
            T result = (await action()).OrThrow();
            Console.WriteLine($"{what}: {watch.ElapsedMilliseconds} ms");
            return result;
        }

        [JSImport("deriveKey", "main.js")]
        private static partial Task<string> DeriveKeyAsync(string password, string salt, int iterations);
    }
}
