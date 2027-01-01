// <copyright file="IndexedDbTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Storage.Browser;
using Lucinda.Tests.Messaging;
using System.Runtime.InteropServices.JavaScript;
using Xunit;

namespace Lucinda.Tests.Browser
{
    /// <summary>The storage in the IndexedDB of a real browser.</summary>
    public class IndexedDbTests
    {
        [Fact]
        public async Task Records_AreStoredReplacedAndDeleted()
        {
            byte[] large = [.. Enumerable.Range(0, 100_000).Select(i => (byte)(i * 7))];
            using (IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync("records"))
            {
                Assert.Empty(await storage.ListAsync());
                await storage.StoreAsync("a", [1]);
                await storage.StoreAsync("a", large);
                await storage.StoreAsync("b", []);
                Assert.Equal(["a", "b"], await storage.ListAsync());
            }

            using IndexedDbSessionStorage reopened = await IndexedDbSessionStorage.OpenAsync("records");
            Assert.Equal(large, await reopened.LoadAsync("a"));
            Assert.Equal<byte[]>([], await reopened.LoadAsync("b"));
            Assert.Null(await reopened.LoadAsync("c"));
            await reopened.DeleteAsync("a");
            await reopened.DeleteAsync("a");
            Assert.Equal(["b"], await reopened.ListAsync());
            await reopened.RequestPersistenceAsync();
        }

        [Fact]
        public async Task Conversation_SurvivesRestarts()
        {
            using MessagingUser bob = new();
            for (int run = 0; run < 3; run++)
            {
                using IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync("alice");
                await using SecureMessaging alice = await SecureMessaging.OpenAsync(Options(storage));
                if (run == 0)
                {
                    (await alice.CreateIdentityAsync()).Ok();
                    (await alice.InitializeSessionAsync("bob", bob.Messaging.CreatePreKeyBundle().Ok())).Ok();
                }

                Assert.Equal($"{run}", bob.Messaging.ReceiveMessage("alice", (await alice.SendMessageAsync("bob", $"{run}")).Ok()).Ok());
                Assert.Equal("y", (await alice.ReceiveMessageAsync("bob", bob.Messaging.SendMessage("alice", "y").Ok())).Ok());
            }
        }

        [Fact]
        public async Task SecondTab_TakesOver()
        {
            using IndexedDbSessionStorage firstStorage = await IndexedDbSessionStorage.OpenAsync("tabs");
            using IndexedDbSessionStorage secondStorage = await IndexedDbSessionStorage.OpenAsync("tabs");
            await using SecureMessaging first = await SecureMessaging.OpenAsync(Options(firstStorage));
            (await first.CreateIdentityAsync()).Ok();
            await using SecureMessaging second = await SecureMessaging.OpenAsync(Options(secondStorage));
            (await first.CreatePreKeyBundleAsync()).Fails(CryptoErrorCode.StorageFailed);
            (await second.CreatePreKeyBundleAsync()).Ok();
        }

        [Fact]
        public async Task ClosedDatabase_IsReported()
        {
            IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync("closed");
            await using SecureMessaging alice = await SecureMessaging.OpenAsync(Options(storage));
            storage.Dispose();
            storage.Dispose();
            (await alice.CreateIdentityAsync()).Fails(CryptoErrorCode.StorageFailed);
            Assert.False(alice.HasIdentity);
            await Assert.ThrowsAsync<ArgumentException>(() => IndexedDbSessionStorage.OpenAsync(" "));
        }

        /// <summary>Without "strict" a browser may report a change before it is on the disk.</summary>
        [Fact]
        public async Task Changes_AreWrittenToTheDisk()
        {
            using IndexedDbSessionStorage storage = await IndexedDbSessionStorage.OpenAsync("durability");
            await JSHost.ImportAsync("spy", "../spy.js");
            SpyModule.Start();
            await storage.StoreAsync("a", [1]);
            await storage.DeleteAsync("a");
            Assert.Equal("strict,strict", SpyModule.Stop());
        }

        private static SecureMessagingOptions Options(IAsyncSessionStorage storage)
        {
            return new SecureMessagingOptions
            {
                CryptoProvider = TestSetup.DefaultProvider,
                Clock = new TestClock().Read,
                AsyncSessionStorage = storage,
                StorageKey = MessagingUser.StorageKey,
            };
        }
    }

    /// <summary>Records the durability of all transactions that change something.</summary>
    internal static partial class SpyModule
    {
        [JSImport("start", "spy")]
        public static partial void Start();

        [JSImport("stop", "spy")]
        public static partial string Stop();
    }
}
