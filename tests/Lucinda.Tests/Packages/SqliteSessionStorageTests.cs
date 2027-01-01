// <copyright file="SqliteSessionStorageTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Storage.Sqlite;
using Lucinda.Tests.Messaging;
using Microsoft.Data.Sqlite;
using Xunit;

namespace Lucinda.Tests.Packages
{
    /// <summary>The storage in an SQLite database.</summary>
    public sealed class SqliteSessionStorageTests : IDisposable
    {
        private readonly string _directory = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"lucinda-{Guid.NewGuid():N}")).FullName;

        private string FilePath => Path.Combine(_directory, "sessions.db");

        public void Dispose()
        {
            Directory.Delete(_directory, recursive: true);
        }

        [Fact]
        public void Conversation_SurvivesRestarts()
        {
            using MessagingUser bob = new();
            for (int run = 0; run < 3; run++)
            {
                using SqliteSessionStorage storage = new(FilePath);
                using SecureMessaging alice = new(Options(storage));
                if (run == 0)
                {
                    alice.CreateIdentity().Ok();
                    alice.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
                }

                Assert.Equal($"{run}", bob.Messaging.ReceiveMessage("alice", alice.SendMessage("bob", $"{run}").Ok()).Ok());
                Assert.Equal("y", alice.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok());
            }
        }

        [Fact]
        public async Task Accounts_WorkAsynchronously()
        {
            using SqliteSessionStorage storage = new(FilePath);
            SecureMessagingOptions options = Options(null);
            options.AsyncSessionStorage = storage;
            await using (AccountMessaging alice = await AccountMessaging.OpenAsync(options))
            {
                (await alice.CreateAccountAsync()).Ok();
            }

            await using AccountMessaging reopened = await AccountMessaging.OpenAsync(options);
            Assert.True(reopened.CanManageDevices);
        }

        [Fact]
        public async Task Records_AreStoredReplacedAndDeleted()
        {
            using SqliteSessionStorage storage = new(FilePath);
            Assert.Empty(storage.GetAllSessionIds().Ok());
            storage.StoreSession("a", [1]).Ok();
            storage.StoreSession("a", [2, 3]).Ok();
            await storage.StoreAsync("b", []);
            Assert.Equal([2, 3], storage.LoadSession("a").Ok());
            Assert.Equal<byte[]>([2, 3], await storage.LoadAsync("a"));
            Assert.Equal<byte[]>([], await storage.LoadAsync("b"));
            Assert.Null(await storage.LoadAsync("c"));
            storage.LoadSession("c").Fails(CryptoErrorCode.StorageFailed);
            Assert.True(storage.SessionExists("a").Ok());
            Assert.False(storage.SessionExists("c").Ok());
            Assert.Equal(["a", "b"], (await storage.ListAsync()).OrderBy(name => name));
            Assert.True(storage.DeleteSession("a").Ok());
            Assert.False(storage.DeleteSession("a").Ok());
            await storage.DeleteAsync("b");
            await storage.DeleteAsync("b");
            Assert.Empty(await storage.ListAsync());
            storage.StoreSession(string.Empty, [1]).Fails(CryptoErrorCode.StorageFailed);
            storage.StoreSession("a", null!).Fails(CryptoErrorCode.StorageFailed);
            await Assert.ThrowsAsync<ArgumentException>(async () => await storage.StoreAsync("a", null!));
        }

        /// <summary>
        /// When a method returns, the change is in the database itself, and not only in a cache or a log. A copy of the file has it.
        /// </summary>
        [Fact]
        public void Changes_ArePermanentAtOnce()
        {
            using SqliteSessionStorage storage = new(FilePath);
            Assert.Equal("delete", storage.GetSetting("journal_mode"));
            Assert.Equal(3L, storage.GetSetting("synchronous"));
            Assert.Equal(1L, storage.GetSetting("secure_delete"));
            for (byte i = 0; i < 5; i++)
            {
                storage.StoreSession("a", [i]).Ok();
                string copy = Path.Combine(_directory, $"copy-{i}.db");
                File.Copy(FilePath, copy);
                using SqliteSessionStorage other = new(copy);
                Assert.Equal([i], other.LoadSession("a").Ok());
            }
        }

        [Fact]
        public void OldRecords_AreOverwritten()
        {
            byte[] old = [.. Enumerable.Range(0, 5000).Select(i => (byte)((i * 7) + (i / 256)))];
            using (SqliteSessionStorage storage = new(FilePath))
            {
                storage.StoreSession("a", old).Ok();
                storage.StoreSession("b", old).Ok();
            }

            Assert.NotEqual(-1, File.ReadAllBytes(FilePath).AsSpan().IndexOf(old.AsSpan(100, 200)));
            using (SqliteSessionStorage storage = new(FilePath))
            {
                storage.StoreSession("a", [1]).Ok();
                storage.DeleteSession("b").Ok();
            }

            Assert.Equal(-1, File.ReadAllBytes(FilePath).AsSpan().IndexOf(old.AsSpan(100, 200)));
            Assert.Equal([FilePath], Directory.GetFiles(_directory));
        }

        /// <summary>For example two processes of the same application.</summary>
        [Fact]
        public void SecondInstance_TakesOver()
        {
            using MessagingUser bob = new();
            using SqliteSessionStorage firstStorage = new(FilePath);
            using SqliteSessionStorage secondStorage = new(FilePath);
            using SecureMessaging first = new(Options(firstStorage));
            first.CreateIdentity().Ok();
            first.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            using SecureMessaging second = new(Options(secondStorage));
            first.SendMessage("bob", "x").Fails(CryptoErrorCode.StorageFailed);
            Assert.Equal("x", bob.Messaging.ReceiveMessage("alice", second.SendMessage("bob", "x").Ok()).Ok());
        }

        [Fact]
        public async Task ClosedAndInvalidDatabases_AreReported()
        {
            Assert.Throws<ArgumentException>(() => new SqliteSessionStorage(" "));
            Assert.Throws<SqliteException>(() => new SqliteSessionStorage(Path.Combine(_directory, "missing", "x.db")));
            string text = Path.Combine(_directory, "text.db");
            await File.WriteAllTextAsync(text, new string('x', 5000));
            Assert.Throws<SqliteException>(() => new SqliteSessionStorage(text));
            Assert.Equal(new string('x', 5000), await File.ReadAllTextAsync(text));

            SqliteSessionStorage storage = new(FilePath);
            using SecureMessaging alice = new(Options(storage));
            storage.Dispose();
            storage.Dispose();
            alice.CreateIdentity().Fails(CryptoErrorCode.StorageFailed);
            Assert.False(alice.HasIdentity);
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await storage.ListAsync());
        }

        private static SecureMessagingOptions Options(ISessionStorage? storage)
        {
            return new SecureMessagingOptions
            {
                CryptoProvider = TestSetup.DefaultProvider,
                Clock = new TestClock().Read,
                SessionStorage = storage,
                StorageKey = MessagingUser.StorageKey,
            };
        }
    }
}
