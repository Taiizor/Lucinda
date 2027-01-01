// <copyright file="RobustnessTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.KeyManagement;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.Ratchet;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Diagnostics;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Unusual orders of events, malicious peers, crashes, and limits.
    /// </summary>
    public class RobustnessTests
    {
        // ---------- Choice of the session ----------
        [Fact]
        public void LateMessageOfAnOldSession_DoesNotRedirectReplies()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Connect("alice", bob, "bob");
            byte[] late = alice.Messaging.SendMessage("bob", "late").Ok();
            alice.Messaging.DeleteSession("bob").Ok();
            clock.Advance(TimeSpan.FromSeconds(5));
            alice.Connect("alice", bob, "bob");
            Assert.Equal("late", bob.Messaging.ReceiveMessage("alice", late).Ok());
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("reply", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "reply").Ok()).Ok());
            }
        }

        [Fact]
        public void NewSession_IsUsedEvenWhenTheClockGoesBack()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Connect("alice", bob, "bob");
            alice.Messaging.DeleteSession("bob").Ok();
            clock.Advance(TimeSpan.FromDays(-3));
            alice.Connect("alice", bob, "bob");
            Assert.Equal("reply", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "reply").Ok()).Ok());
        }

        [Fact]
        public void SimultaneousStart_ConvergesToOneSession()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new(configure: options => options.MaxArchivedSessions = 1);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            bob.Messaging.InitializeSession("alice", alice.Messaging.CreatePreKeyBundle().Ok()).Ok();
            for (int i = 0; i < 70; i++)
            {
                byte[] fromAlice = alice.Messaging.SendMessage("bob", "a").Ok();
                byte[] fromBob = bob.Messaging.SendMessage("alice", "b").Ok();
                bob.Messaging.ReceiveMessage("alice", fromAlice).Ok();
                alice.Messaging.ReceiveMessage("bob", fromBob).Ok();
            }

            // Keys are exchanged even when all messages cross each other.
            Assert.True(alice.Messaging.GetSessionInfo("bob").Ok().PostQuantumExchanges >= 1);

            // As soon as they do not, both sides use the same session.
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "a").Ok()).Ok();
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "b").Ok()).Ok();
            int difference = alice.Messaging.GetSessionInfo("bob").Ok().PostQuantumExchanges - bob.Messaging.GetSessionInfo("alice").Ok().PostQuantumExchanges;
            Assert.InRange(difference, -1, 1);
        }

        /// <summary>The server gave a bundle to two contacts. The session that Alice starts with it never works.</summary>
        [Fact]
        public void UnusableNewSession_YieldsToTheWorkingOne()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            using MessagingUser carol = new(clock: clock);
            alice.Connect("alice", bob, "bob");
            PreKeyBundle used = bob.Messaging.CreatePreKeyBundle().Ok();
            carol.Messaging.InitializeSession("bob", used).Ok();
            bob.Messaging.ReceiveMessage("carol", carol.Messaging.SendMessage("bob", "x").Ok()).Ok();

            alice.Messaging.InitializeSession("bob", used).Ok();
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "lost").Ok()).Fails(CryptoErrorCode.PreKeyUnavailable);
            clock.Advance(TimeSpan.FromSeconds(1));
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "still here").Ok()).Ok();
            Assert.Equal("again", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "again").Ok()).Ok());
        }

        /// <summary>The clocks of the two users never agree, and Bob loses his sessions.</summary>
        [Theory]
        [InlineData(10)]
        [InlineData(-10)]
        [InlineData(5000)]
        public void ReinstallWithDifferentClocks_EndsInTheNewSession(int minutes)
        {
            TestClock aliceClock = new();
            TestClock bobClock = new();
            aliceClock.Advance(TimeSpan.FromMinutes(minutes));
            using MessagingUser alice = new(clock: aliceClock);
            using MessagingUser bob = new(clock: bobClock);
            alice.Connect("alice", bob, "bob");
            bob.Messaging.ForgetPeer("alice").Ok();
            bobClock.Advance(TimeSpan.FromMinutes(1));
            aliceClock.Advance(TimeSpan.FromMinutes(1));
            bob.Connect("bob", alice, "alice");
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("a", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "a").Ok()).Ok());
                Assert.Equal("b", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "b").Ok()).Ok());
            }
        }

        /// <summary>Afterwards late messages have to be recognized as late again.</summary>
        [Fact]
        public void SendingWithAWrongClock_HasNoLastingEffect()
        {
            TestClock aliceClock = new();
            using MessagingUser alice = new(clock: aliceClock);
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            aliceClock.Advance(TimeSpan.FromDays(3));
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "x").Ok()).Ok();
            aliceClock.Advance(TimeSpan.FromDays(-3) + TimeSpan.FromSeconds(1));
            byte[] late = alice.Messaging.SendMessage("bob", "late").Ok();
            alice.Messaging.DeleteSession("bob").Ok();
            aliceClock.Advance(TimeSpan.FromSeconds(1));
            alice.Connect("alice", bob, "bob");
            Assert.Equal("late", bob.Messaging.ReceiveMessage("alice", late).Ok());
            Assert.Equal("y", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok());
        }

        [Fact]
        public void SecondInstanceDuringAWrite_IsNoticed()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            SecureMessaging? second = null;
            alice.Storage.AfterWrite = () =>
            {
                alice.Storage.AfterWrite = () => { };
                second = new SecureMessaging(new SecureMessagingOptions
                {
                    CryptoProvider = TestSetup.DefaultProvider,
                    SessionStorage = alice.Storage,
                    StorageKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)],
                    Clock = new TestClock().Read,
                });
            };
            alice.Messaging.SendMessage("bob", "x").Fails(CryptoErrorCode.StorageFailed);
            Assert.Equal("y", bob.Messaging.ReceiveMessage("alice", second!.SendMessage("bob", "y").Ok()).Ok());
            second.Dispose();
        }

        [Fact]
        public void NewDeviceWithTheSameIdentity_CanPublishKeys()
        {
            TestClock clock = new();
            using MessagingUser bob = new(clock: clock);
            using MessagingUser contact = new(clock: clock);
            PreKeyPublication server = bob.Messaging.CreatePreKeyPublication(100).Ok();
            clock.Advance(TimeSpan.FromMinutes(1));
            using SecureMessaging device = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider, Clock = clock.Read });
            device.ImportIdentity(bob.Messaging.ExportIdentity().Ok()).Ok();
            PreKeyPublication publication = device.CreatePreKeyPublication(3).Ok();
            byte[] old = server.ToBytes();
            Assert.True(server.Merge(publication).Ok());
            Assert.False(server.Merge(publication).Ok());

            // The private parts of the old keys are gone, so the server must not give them out any more.
            Assert.Equal(3, server.RemainingOneTimePreKeys);
            Assert.False(server.Merge(PreKeyPublication.FromBytes(old).Ok()).Ok());
            Assert.Equal(3, server.RemainingOneTimePreKeys);
            contact.Messaging.InitializeSession("bob", server.TakeBundle()).Ok();
            Assert.Equal("hi", device.ReceiveMessage("contact", contact.Messaging.SendMessage("bob", "hi").Ok()).Ok());
        }

        [Fact]
        public void UnansweredStarts_DoNotPushOutTheWorkingSession()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            byte[] underWay = bob.Messaging.SendMessage("alice", "under way").Ok();
            for (int i = 0; i < 8; i++)
            {
                alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            }

            Assert.Equal("under way", alice.Messaging.ReceiveMessage("bob", underWay).Ok());
        }

        // ---------- Limits in time ----------
        [Fact]
        public void ExpiredKeys_AreDeletedWithoutNewMessages()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Connect("alice", bob, "bob");
            byte[] missing = alice.Messaging.SendMessage("bob", "missing").Ok();
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "next").Ok()).Ok();
            using SecureMessaging early = bob.Steal();
            Assert.Equal("missing", early.ReceiveMessage("alice", missing).Ok());

            clock.Advance(TimeSpan.FromDays(31));
            bob.Messaging.ReceiveMessage("alice", missing).Fails(CryptoErrorCode.DuplicateMessage, CryptoErrorCode.AuthenticationFailed);

            // Even when the clock goes back, because the key was deleted on the way.
            bob.Restart();
            clock.Advance(TimeSpan.FromDays(-31));
            bob.Messaging.ReceiveMessage("alice", missing).Fails(CryptoErrorCode.DuplicateMessage, CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void StaleSessions_AreDeletedDuringAConversation()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Connect("alice", bob, "bob");
            byte[] late = alice.Messaging.SendMessage("bob", "late").Ok();
            clock.Advance(TimeSpan.FromSeconds(1));
            alice.Connect("alice", bob, "bob");
            clock.Advance(TimeSpan.FromDays(31));
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "still here").Ok()).Ok();
            Assert.Equal(1, bob.Messaging.GetSessionInfo("alice").Ok().SessionCount);
            bob.Messaging.ReceiveMessage("alice", late).Fails(CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void ReplacedSignedPreKey_ExpiresByItself()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            bob.Messaging.RotateSignedPreKey().Ok();
            clock.Advance(TimeSpan.FromDays(30));
            bob.Messaging.ReceiveMessage("alice", message).Fails(CryptoErrorCode.PreKeyUnavailable);
        }

        // ---------- Storage ----------
        [Fact]
        public void WrongStorageKey_IsReportedBeforeThereArePeers()
        {
            TestStorage storage = new();
            SecureMessagingOptions options = new() { CryptoProvider = TestSetup.DefaultProvider, SessionStorage = storage, StorageKey = MessagingUser.StorageKey };
            using (SecureMessaging first = new(options))
            {
                first.CreateIdentity().Ok();
            }

            options.StorageKey = [.. Enumerable.Repeat((byte)1, 32)];
            Assert.Throws<InvalidOperationException>(() => new SecureMessaging(options));
            options.StorageKey = MessagingUser.StorageKey;
            using SecureMessaging again = new(options);
            Assert.True(again.HasIdentity);
        }

        [Fact]
        public void DeletedRecord_IsNoticed()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            foreach (string name in bob.Storage.Records.Keys.Where(name => !name.EndsWith("-owner")))
            {
                TestStorage storage = bob.Storage.Copy();
                storage.Records.TryRemove(name, out _);
                using MessagingUser other = new();
                Assert.Throws<InvalidOperationException>(() => new MessagingUser(storage: storage));
            }
        }

        /// <summary>Restarts from the storage as it was after each single write.</summary>
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        public void CrashBetweenWrites_AllowsNoReplay(int oneTimePreKeys)
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyPublication(oneTimePreKeys).Ok().TakeBundle()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "pay 100").Ok();
            TestStorage before = bob.Storage.Copy();
            List<TestStorage> snapshots = [];
            bob.Storage.AfterWrite = () => snapshots.Add(bob.Storage.Copy());
            bob.Messaging.ReceiveMessage("alice", message).Ok();
            Assert.True(snapshots.Count >= 3);

            foreach ((TestStorage snapshot, int expected) in snapshots.Select(snapshot => (snapshot, 0)).Prepend((before, 1)))
            {
                using MessagingUser restarted = new(storage: snapshot);
                int received = 0;
                for (int i = 0; i < 2; i++)
                {
                    received += restarted.Messaging.ReceiveMessage("alice", message).IsSuccess ? 1 : 0;
                    restarted.Messaging.DeleteSession("alice");
                }

                Assert.Equal(expected, received);
                Assert.Equal(0, restarted.Messaging.UnusedOneTimePreKeys);
            }
        }

        [Fact]
        public void ReceiveData_LetsTheApplicationStoreFirst()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "important").Ok();
            List<string> stored = [];
            bob.Messaging.ReceiveData("alice", message, _ => throw new IOException("The disk is full.")).Fails(CryptoErrorCode.General);
            Assert.False(bob.Messaging.HasSession("alice"));
            bob.Messaging.ReceiveData("alice", message, data => stored.Add(Encoding.UTF8.GetString(data))).Ok();
            Assert.Equal(["important"], stored);
        }

        /// <summary>
        /// A storage reports a failure, and nobody knows whether the write has happened. Every record that the index names must exist, or the whole storage could not be opened any more.
        /// </summary>
        [Theory]
        [InlineData(false, false)]
        [InlineData(false, true)]
        [InlineData(true, false)]
        [InlineData(true, true)]
        public void FailingStorage_CanAlwaysBeOpenedAgain(bool staysFull, bool failsTooLate)
        {
            int failures = 0;
            for (int writes = 0; writes < 8; writes++)
            {
                using MessagingUser alice = new();
                using MessagingUser bob = new();
                using MessagingUser carol = new();
                alice.Messaging.InitializeSession("carol", carol.Messaging.CreatePreKeyBundle().Ok()).Ok();
                byte[] message = Start(bob, alice, "alice");
                alice.Storage.StaysFull = staysFull;
                alice.Storage.FailsTooLate = failsTooLate;
                Fail(() => alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()));
                Fail(() => alice.Messaging.ReceiveMessage("bob", message));
                Fail(() => alice.Messaging.ForgetPeer("carol"));

                // Repeating it in the same instance helps, and the peer does not come back.
                alice.Messaging.ForgetPeer("carol").Ok();
                alice.Restart();
                Assert.False(alice.Messaging.HasSession("carol"));
                Assert.DoesNotContain("carol", alice.Messaging.ListPeers());
                alice.Connect("alice", bob, "bob");

                void Fail<T>(Func<CryptoResult<T>> action)
                {
                    alice.Storage.WritesUntilFailure = writes;
                    failures += action().IsFailure ? 1 : 0;
                    alice.Storage.WritesUntilFailure = int.MaxValue;
                    using SecureMessaging restarted = alice.Steal();
                    Assert.True(restarted.HasIdentity);
                }
            }

            Assert.InRange(failures, 6, 24);

            static byte[] Start(MessagingUser sender, MessagingUser recipient, string name)
            {
                sender.Messaging.InitializeSession(name, recipient.Messaging.CreatePreKeyBundle().Ok()).Ok();
                return sender.Messaging.SendMessage(name, "hello").Ok();
            }
        }

        /// <summary>An application runs for months, and is used every day. A key that is not needed any more has to go without a restart.</summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void ExpiredSignedPreKey_IsDeletedWhileMessagesArriveOrLeave(bool receives)
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            bob.Connect("bob", alice, "alice");
            alice.Messaging.RotateSignedPreKey().Ok();
            Assert.Equal(2, CountSignedPreKeys(alice));
            clock.Advance(TimeSpan.FromDays(29));
            Use();
            Assert.Equal(2, CountSignedPreKeys(alice));
            clock.Advance(TimeSpan.FromDays(2));
            Use();
            Assert.Equal(1, CountSignedPreKeys(alice));

            void Use()
            {
                if (receives)
                {
                    alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "x").Ok()).Ok();
                }
                else
                {
                    alice.Messaging.SendMessage("bob", "x").Ok();
                }
            }

            static int CountSignedPreKeys(MessagingUser user)
            {
                // As a thief would do it, who has the storage and its key.
                SuiteContext suite = user.Messaging.Suite;
                SealedStorage storage = SealedStorage.Open(new SynchronousStorage(user.Storage.Copy()), suite.Cipher, MessagingUser.StorageKey).AsTask().GetAwaiter().GetResult();
                WireReader reader = new(storage.Load("prekeys", string.Empty).AsTask().GetAwaiter().GetResult()!);
                suite.ReadHeader(reader);
                return PreKeyStore.Read(reader).SignedCount;
            }
        }

        [Fact]
        public void KeyOfZeros_IsRefused()
        {
            SecureMessagingOptions options = new() { CryptoProvider = TestSetup.DefaultProvider, SessionStorage = new TestStorage(), StorageKey = new byte[32] };
            Assert.Throws<ArgumentException>(() => new SecureMessaging(options));
            using GroupSession group = Group("alice", "bob");
            group.ExportState(new byte[32]).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Throws<ArgumentException>(() => RecoveryKey.FromBytes(new byte[32]));
        }

        [Fact]
        public void SecondInstance_TakesOverTheStorage()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            using MessagingUser second = new(storage: alice.Storage);
            alice.Messaging.SendMessage("bob", "with an old key").Fails(CryptoErrorCode.StorageFailed);
            bob.Messaging.ReceiveMessage("alice", second.Messaging.SendMessage("bob", "x").Ok()).Ok();
            alice.Messaging.SendMessage("bob", "with an old key").Fails(CryptoErrorCode.StorageFailed);
        }

        /// <summary>The lock lets the same thread in again. The inner call would wipe keys that the outer one still uses.</summary>
        [Fact]
        public void CallsFromACallback_FailWithoutDamage()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            for (int i = 0; i < 3; i++)
            {
                byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
                CryptoResult<byte[]>? inner = null;
                bob.Messaging.ReceiveData("alice", message, _ =>
                {
                    inner = bob.Messaging.SendMessage("alice", "receipt");
                    Assert.Throws<InvalidOperationException>(bob.Messaging.Dispose);
                }).Ok();
                inner!.Fails(CryptoErrorCode.InvalidArgument);
                Assert.Equal("y", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok());
            }
        }

        [Fact]
        public void WipedKeys_AreRefused()
        {
            Assert.Throws<System.Security.Cryptography.CryptographicException>(() => EllipticRatchet.ChainKdf(new byte[32]));
        }

        [Fact]
        public void ReceiveGroupKey_LetsTheApplicationStoreFirst()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            using GroupSession aliceGroup = Group("alice", "bob");
            using GroupSession bobGroup = Group("bob", "alice");
            byte[] key = alice.Messaging.SendGroupKey("bob", aliceGroup).Ok();
            byte[]? state = null;
            bob.Messaging.ReceiveGroupKey("alice", key, bobGroup, () => throw new IOException("The disk is full.")).Fails(CryptoErrorCode.General);
            bob.Messaging.ReceiveGroupKey("alice", key, bobGroup, () => state = bobGroup.ExportState(MessagingUser.StorageKey).Ok()).Ok();
            using GroupSession restored = GroupSession.ImportState(state!, MessagingUser.StorageKey, Options()).Ok();
            Assert.True(restored.HasSenderKey("alice"));
        }

        // ---------- Malicious or broken input ----------
        [Fact]
        public void RepeatedUpload_DoesNotGiveOutAKeyTwice()
        {
            using MessagingUser bob = new();
            byte[] upload = bob.Messaging.CreatePreKeyPublication(3).Ok().ToBytes();
            byte[] later = bob.Messaging.CreatePreKeyPublication(2).Ok().ToBytes();
            bob.Messaging.RotateSignedPreKey().Ok();
            byte[] latest = bob.Messaging.CreatePreKeyPublication(0).Ok().ToBytes();
            PreKeyPublication server = PreKeyPublication.FromBytes(upload).Ok();
            List<long> given = [server.TakeBundle().OneTimePreKey!.Id];
            foreach (byte[] repeated in new[] { upload, latest, later, upload, later })
            {
                server = PreKeyPublication.FromBytes(server.ToBytes()).Ok();
                server.Merge(PreKeyPublication.FromBytes(repeated).Ok()).Ok();
            }

            while (server.RemainingOneTimePreKeys > 0)
            {
                given.Add(server.TakeBundle().OneTimePreKey!.Id);
            }

            Assert.Equal(5, given.Count);
            Assert.Equal(5, given.Distinct().Count());
            Assert.Equal(PreKeyPublication.FromBytes(latest).Ok().TakeBundle().SignedPreKey.Id, server.TakeBundle().SignedPreKey.Id);
        }

        [Fact]
        public void LargeForgedHeader_IsRejectedQuickly()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");

            // Many chains with a missing message each, so there are many header keys to try.
            for (int i = 0; i < 60; i++)
            {
                alice.Messaging.SendMessage("bob", "lost").Ok();
                bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "x").Ok()).Ok();
                alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok();
            }

            using WireWriter forged = new();
            forged.Raw(alice.Messaging.SendMessage("bob", "x").Ok()[..4]).Vector(new byte[20_000_000]).Raw(new byte[100]);
            byte[] message = forged.ToArray();
            Stopwatch watch = Stopwatch.StartNew();
            bob.Messaging.ReceiveMessage("alice", message).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.True(watch.ElapsedMilliseconds < 1000, $"It took {watch.ElapsedMilliseconds} ms.");
        }

        [Theory]
        [InlineData(TestSetup.Managed)]
        [InlineData(TestSetup.Native)]
        public void InvalidEncapsulationKey_IsRejectedWithItsMessage(string providerName)
        {
            Assert.SkipUnless(providerName == TestSetup.Managed || DotNetCryptoProvider.IsPostQuantumSupported, "The platform has no ML-KEM.");
            MaliciousProvider provider = new();
            using SecureMessaging mallory = new(new SecureMessagingOptions { CryptoProvider = provider });
            using MessagingUser bob = new(provider: providerName);
            mallory.CreateIdentity().Ok();
            provider.IsMalicious = true;
            mallory.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();

            // The key arrives in 14 chunks, and shows its fault with the last one.
            CryptoResult<string> received = default!;
            int accepted = 0;
            for (; accepted < 100; accepted++)
            {
                received = bob.Messaging.ReceiveMessage("mallory", mallory.SendMessage("bob", "3").Ok());
                if (received.IsFailure)
                {
                    break;
                }

                bob.Messaging.SendMessage("mallory", "4").Ok();
            }

            Assert.Equal(13, accepted);
            bob.Messaging.SendMessage("mallory", "5").Ok();
        }

        [Fact]
        public void NamesWithoutExactEncoding_AreRejected()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("\uD800", bob.Messaging.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Throws<ArgumentException>(() => new GroupSession("\uDC00", "alice", Options()));
        }

        [Fact]
        public void HandshakeSecrets_AreWiped()
        {
            SuiteContext suite = SuiteContext.Create(CipherSuite.P384MLKem1024, TestSetup.DefaultProvider);
            using AsymmetricKeyPair preKey = suite.Agreement.GenerateKeyPair();
            PreKeyRecord record = new(new PublicPreKey(1, preKey.PublicKey, null, []), preKey.PrivateKey, null, 0);
            RatchetLimits limits = new(1000, 1000, 1000, 0);
            static byte[] Key(byte value)
            {
                return [.. Enumerable.Repeat(value, 32)];
            }

            HandshakeSecrets forAlice = new(Key(1), Key(2), Key(3), Key(4), new byte[64]);
            HandshakeSecrets forBob = new(Key(1), Key(2), Key(3), Key(4), new byte[64]);
            TripleRatchet alice = TripleRatchet.CreateInitiator(suite, forAlice, preKey.PublicKey);
            TripleRatchet initial = TripleRatchet.CreateResponder(suite, forBob, record);
            TripleRatchet bob = initial.Clone();
            Assert.Equal([5], bob.Decrypt(alice.Encrypt([5]), limits));
            initial.WipeExcept(bob);
            Assert.All([forAlice.ClassicalRootKey, forAlice.PostQuantumRootKey, forBob.ClassicalRootKey, forBob.PostQuantumRootKey], key => Assert.Equal(new byte[32], key));
            Assert.Contains(preKey.PrivateKey, value => value != 0);
            Assert.Contains(record.AgreementPrivate, value => value != 0);
            Assert.Equal([6], bob.Decrypt(alice.Encrypt([6]), limits));
        }

        // ---------- Groups ----------
        [Fact]
        public void RemovedMember_CannotReadOrReturn()
        {
            using GroupSession alice = Group("alice", "bob");
            using GroupSession bob = Group("bob", "alice");
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();

            // The key of Bob has never arrived. He still has to be locked out.
            Assert.True(alice.RemoveParticipant("bob"));
            Assert.True(alice.IsRekeyRequired);
            alice.ReKey().Ok();
            alice.ProcessDistributionMessage("bob", bob.CreateDistributionMessage().Ok()).Fails(CryptoErrorCode.NotAMember);
            Assert.Empty(alice.GetParticipants());

            using MessagingUser aliceUser = new();
            using MessagingUser bobUser = new();
            aliceUser.Connect("alice", bobUser, "bob");
            aliceUser.Messaging.SendGroupKey("bob", alice).Fails(CryptoErrorCode.NotAMember);
        }

        [Fact]
        public void StolenSenderKey_IsUselessAfterTheReplacement()
        {
            using GroupSession alice = Group("alice", "bob");
            using GroupSession bob = Group("bob", "alice");
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            byte[] late = alice.Encrypt([1]).Ok();
            bob.Decrypt(alice.Encrypt([2]).Ok()).Ok();
            using GroupSession thief = GroupSession.ImportState(alice.ExportState(MessagingUser.StorageKey).Ok(), MessagingUser.StorageKey, Options()).Ok();
            byte[] forgedBefore = thief.Encrypt([3]).Ok();

            alice.ReKey().Ok();
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            bob.Decrypt(forgedBefore).Fails(CryptoErrorCode.AuthenticationFailed);
            bob.Decrypt(thief.Encrypt([4]).Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal([1], bob.Decrypt(late).Ok().Data);
        }

        [Fact]
        public void DistributionMessages_MayArriveInAnyOrder()
        {
            using GroupSession alice = Group("alice", "bob");
            using GroupSession bob = Group("bob", "alice");
            List<(byte[] Key, byte[] Message)> generations = [];
            for (byte i = 0; i < 4; i++)
            {
                byte[] key = alice.CreateDistributionMessage().Ok();
                generations.Add((key, alice.Encrypt([i]).Ok()));
                alice.ReKey().Ok();
            }

            Assert.True(bob.ProcessDistributionMessage("alice", generations[3].Key).Ok());
            bob.ProcessDistributionMessage("alice", generations[0].Key).Fails(CryptoErrorCode.OutdatedKey);
            Assert.True(bob.ProcessDistributionMessage("alice", generations[1].Key).Ok());
            Assert.True(bob.ProcessDistributionMessage("alice", generations[2].Key).Ok());
            bob.Decrypt(generations[0].Message).Fails(CryptoErrorCode.NoSession);
            for (byte i = 1; i < 4; i++)
            {
                Assert.Equal([i], bob.Decrypt(generations[i].Message).Ok().Data);
            }
        }

        [Fact]
        public void ReplacedSenderKeys_Expire()
        {
            TestClock clock = new();
            GroupSessionOptions options = Options();
            options.Clock = clock.Read;
            using GroupSession alice = Group("alice", "bob", options);
            using GroupSession bob = Group("bob", "alice", options);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            byte[] late = alice.Encrypt([1]).Ok();
            alice.ReKey().Ok();
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            clock.Advance(TimeSpan.FromDays(31));
            bob.Decrypt(late).Fails(CryptoErrorCode.NoSession);
        }

        /// <summary>The clock is a year ahead for a moment. The keys from then must not stay for a year.</summary>
        [Fact]
        public void WrongClock_DoesNotKeepKeysForAYear()
        {
            TestClock clock = new();
            GroupSessionOptions options = Options();
            options.Clock = clock.Read;
            using MessagingUser user = new(clock: clock);
            byte[] expected = Key();
            clock.Advance(TimeSpan.FromDays(365));
            byte[] early = Key();
            Assert.NotEqual(expected, early);
            using GroupSession group = Group("alice", "bob", options);
            Assert.Equal(early, Key());
            clock.Advance(TimeSpan.FromDays(-365));
            byte[] later = Key();
            Assert.NotEqual(early, later);
            Assert.Equal(later, Key());
            Assert.True(group.IsRekeyRequired);
            group.Encrypt([1]).Fails(CryptoErrorCode.RekeyRequired);
            group.ReKey().Ok();
            group.Encrypt([1]).Ok();

            byte[] Key()
            {
                return user.Messaging.CreatePreKeyPublication(0).Ok().TakeBundle().SignedPreKey.AgreementKey;
            }
        }

        [Fact]
        public void RepeatedSenderKey_HelpsAMemberWhoMissedTooMuch()
        {
            GroupSessionOptions options = Options();
            options.MaxSkippedMessages = 3;
            using GroupSession alice = Group("alice", "bob", options);
            using GroupSession bob = Group("bob", "alice", options);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            byte[][] missed = [.. Enumerable.Range(0, 5).Select(i => alice.Encrypt([(byte)i]).Ok())];
            bob.Decrypt(alice.Encrypt([9]).Ok()).Fails(CryptoErrorCode.TooManySkippedMessages);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            Assert.Equal([10], bob.Decrypt(alice.Encrypt([10]).Ok()).Ok().Data);

            // Messages from before are still accepted, once.
            Assert.All(Enumerable.Range(0, 5), i => Assert.Equal([(byte)i], bob.Decrypt(missed[i]).Ok().Data));
            bob.Decrypt(missed[0]).Fails(CryptoErrorCode.DuplicateMessage);
        }

        [Fact]
        public void SenderKeysFromTheFuture_AreRejected()
        {
            TestClock wrong = new();
            TestClock right = new();
            wrong.Advance(TimeSpan.FromDays(3));
            GroupSessionOptions options = Options();
            options.Clock = wrong.Read;
            using GroupSession alice = Group("alice", "bob", options);
            options.Clock = right.Read;
            using GroupSession bob = Group("bob", "alice", options);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Fails(CryptoErrorCode.OutdatedKey);
            Assert.False(bob.HasSenderKey("alice"));
        }

        /// <summary>The clock of Alice was wrong only for a moment, but she replaced her key then.</summary>
        [Theory]
        [InlineData(3)]
        [InlineData(0.5)]
        public void ReKeyWithAWrongClock_HasNoLastingEffect(double days)
        {
            TestClock aliceClock = new();
            TestClock bobClock = new();
            GroupSessionOptions options = Options();
            options.Clock = aliceClock.Read;
            using GroupSession alice = Group("alice", "bob", options);
            options.Clock = bobClock.Read;
            using GroupSession bob = Group("bob", "alice", options);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            aliceClock.Advance(TimeSpan.FromDays(days));
            alice.ReKey().Ok();
            CryptoResult<bool> wrong = bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok());
            Assert.Equal(days < 1, wrong.IsSuccess);
            aliceClock.Advance(TimeSpan.FromDays(-days) + TimeSpan.FromMinutes(1));
            for (int i = 0; i < 3; i++)
            {
                alice.ReKey().Ok();
                bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
                Assert.Equal([1], bob.Decrypt(alice.Encrypt([1]).Ok()).Ok().Data);
            }
        }

        /// <summary>The clock of Alice was ten minutes ahead, and then she lost her group.</summary>
        [Fact]
        public void OutdatedSenderKey_IsReportedAndCanBeResolved()
        {
            using MessagingUser aliceUser = new();
            using MessagingUser bobUser = new();
            aliceUser.Connect("alice", bobUser, "bob");
            TestClock clock = new();
            GroupSessionOptions options = Options();
            options.Clock = clock.Read;
            using GroupSession bob = Group("bob", "alice", options);
            clock.Advance(TimeSpan.FromMinutes(10));
            using GroupSession before = Group("alice", "bob", options);
            clock.Advance(TimeSpan.FromMinutes(-9));
            using GroupSession after = Group("alice", "bob", options);
            bobUser.Messaging.ReceiveGroupKey("alice", aliceUser.Messaging.SendGroupKey("bob", before).Ok(), bob).Ok();
            byte[] key = aliceUser.Messaging.SendGroupKey("bob", after).Ok();
            bobUser.Messaging.ReceiveGroupKey("alice", key, bob).Fails(CryptoErrorCode.OutdatedKey);
            bob.RemoveParticipant("alice");
            bob.AddParticipant("alice").Ok();
            bobUser.Messaging.ReceiveGroupKey("alice", key, bob).Ok();
            Assert.Equal([1], bob.Decrypt(after.Encrypt([1]).Ok()).Ok().Data);
        }

        [Fact]
        public void ExpiredGroupMessageKeys_LeaveTheState()
        {
            TestClock clock = new();
            GroupSessionOptions options = Options();
            options.Clock = clock.Read;
            using GroupSession alice = Group("alice", "bob", options);
            using GroupSession bob = Group("bob", "alice", options);
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            byte[] missing = alice.Encrypt([1]).Ok();
            bob.Decrypt(alice.Encrypt([2]).Ok()).Ok();
            clock.Advance(TimeSpan.FromDays(31));
            byte[] state = bob.ExportState(MessagingUser.StorageKey).Ok();
            clock.Advance(TimeSpan.FromDays(-31));
            using GroupSession stolen = GroupSession.ImportState(state, MessagingUser.StorageKey, options).Ok();
            stolen.Decrypt(missing).Fails(CryptoErrorCode.DuplicateMessage);
        }

        [Fact]
        public void FailingStorage_LeavesTheGroupUnchanged()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            using GroupSession aliceGroup = Group("alice", "bob");
            using GroupSession bobGroup = Group("bob", "alice");
            byte[] key = alice.Messaging.SendGroupKey("bob", aliceGroup).Ok();
            bob.Storage.WritesUntilFailure = 0;
            bob.Messaging.ReceiveGroupKey("alice", key, bobGroup).Fails(CryptoErrorCode.StorageFailed);
            Assert.False(bobGroup.HasSenderKey("alice"));
            Assert.True(bob.Messaging.ReceiveGroupKey("alice", key, bobGroup).Ok());
            Assert.True(bobGroup.HasSenderKey("alice"));
        }

        private static GroupSessionOptions Options()
        {
            return new GroupSessionOptions { CryptoProvider = TestSetup.DefaultProvider };
        }

        private static GroupSession Group(string name, string other, GroupSessionOptions? options = null)
        {
            GroupSession session = new("group", name, options ?? Options());
            session.Initialize().Ok();
            session.AddParticipant(other).Ok();
            return session;
        }

        /// <summary>Creates encapsulation keys with coefficients above the modulus.</summary>
        private sealed class MaliciousProvider : ICryptoProvider
        {
            public bool IsMalicious { get; set; }

            public string Name => "malicious";

            public IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm)
            {
                return TestSetup.DefaultProvider.GetKeyAgreement(algorithm);
            }

            public IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm)
            {
                return new Kem(this, TestSetup.DefaultProvider.GetKeyEncapsulation(algorithm)!);
            }

            public ISignatureScheme? GetSignature(SignatureAlgorithm algorithm)
            {
                return TestSetup.DefaultProvider.GetSignature(algorithm);
            }

            public IAesCbc? GetAesCbc()
            {
                return TestSetup.DefaultProvider.GetAesCbc();
            }

            private sealed class Kem(MaliciousProvider owner, IKeyEncapsulation inner) : IKeyEncapsulation
            {
                public int EncapsulationKeySize => inner.EncapsulationKeySize;

                public int CiphertextSize => inner.CiphertextSize;

                public AsymmetricKeyPair GenerateKeyPair()
                {
                    AsymmetricKeyPair pair = inner.GenerateKeyPair();
                    return owner.IsMalicious
                        ? new AsymmetricKeyPair([.. Enumerable.Repeat((byte)0xFF, EncapsulationKeySize)], pair.PrivateKey)
                        : pair;
                }

                public void Encapsulate(byte[] encapsulationKey, out byte[] ciphertext, out byte[] sharedSecret)
                {
                    inner.Encapsulate(encapsulationKey, out ciphertext, out sharedSecret);
                }

                public byte[] Decapsulate(byte[] privateKey, byte[] ciphertext)
                {
                    return inner.Decapsulate(privateKey, ciphertext);
                }
            }
        }
    }
}
