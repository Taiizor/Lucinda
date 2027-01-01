// <copyright file="SecureMessagingTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    public class SecureMessagingTests
    {
        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Conversation_WorksInBothDirections(CipherSuite suite, string provider)
        {
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();

            for (int i = 0; i < 35; i++)
            {
                Assert.Equal($"a{i} 你好 🔐", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", $"a{i} 你好 🔐").Ok()).Ok());
                Assert.Equal($"b{i}", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", $"b{i}").Ok()).Ok());
            }

            SessionInfo info = alice.Messaging.GetSessionInfo("bob").Ok();
            Assert.True(info.IsAcknowledged);
            Assert.Equal(suite, info.Suite);
            Assert.Equal(suite == CipherSuite.ClassicalP384, info.PostQuantumExchanges == 0);
        }

        /// <summary>The browser takes P-384 and AES from BouncyCastle, and all other platforms take them from .NET.</summary>
        [Fact]
        public void BrowserAndServer_UnderstandEachOther()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), "This test needs the P-384 of .NET.");
            using SecureMessaging browser = new(new SecureMessagingOptions { CryptoProvider = new BrowserProvider() });
            using SecureMessaging server = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            browser.CreateIdentity().Ok();
            server.CreateIdentity().Ok();
            browser.InitializeSession("server", server.CreatePreKeyBundle().Ok()).Ok();
            for (int i = 0; i < 5; i++)
            {
                Assert.Equal("ping", server.ReceiveMessage("browser", browser.SendMessage("server", "ping").Ok()).Ok());
                Assert.Equal("pong", browser.ReceiveMessage("server", server.SendMessage("browser", "pong").Ok()).Ok());
            }

            Assert.Equal(browser.GetSafetyNumber("server").Ok(), server.GetSafetyNumber("browser").Ok());

            // The same user can move from one to the other.
            using SecureMessaging moved = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            moved.ImportIdentity(browser.ExportIdentity().Ok()).Ok();
            server.InitializeSession("moved", moved.CreatePreKeyBundle().Ok()).Ok();
            Assert.Equal("hi", moved.ReceiveMessage("server", server.SendMessage("moved", "hi").Ok()).Ok());
        }

        [Fact]
        public void Providers_CanTalkToEachOther()
        {
            Assert.SkipUnless(DotNetCryptoProvider.IsPostQuantumSupported, "The platform has no ML-KEM.");
            using MessagingUser alice = new(provider: TestSetup.Native);
            using MessagingUser bob = new(provider: TestSetup.Managed);
            alice.Connect("alice", bob, "bob");
            for (int i = 0; i < 90; i++)
            {
                Assert.Equal("x", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "x").Ok()).Ok());
                Assert.Equal("y", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok());
            }

            Assert.True(alice.Messaging.GetSessionInfo("bob").Ok().PostQuantumExchanges >= 3);
        }

        [Fact]
        public void EmptyAndLargeMessages_Work()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            byte[] large = new byte[1_000_000];
            Random.Shared.NextBytes(large);
            Assert.Empty(bob.Messaging.ReceiveData("alice", alice.Messaging.SendMessage("bob", Array.Empty<byte>()).Ok()).Ok());
            Assert.Equal(large, bob.Messaging.ReceiveData("alice", alice.Messaging.SendMessage("bob", large).Ok()).Ok());
        }

        [Fact]
        public void SeveralContacts_CanWriteToTheSameUser()
        {
            using MessagingUser bob = new();
            for (int i = 0; i < 4; i++)
            {
                using MessagingUser contact = new();
                contact.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
                Assert.Equal("hi", bob.Messaging.ReceiveMessage($"contact{i}", contact.Messaging.SendMessage("bob", "hi").Ok()).Ok());
                Assert.Equal("hello", contact.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage($"contact{i}", "hello").Ok()).Ok());
            }
        }

        [Fact]
        public void BundleThatWasUsedTwice_FailsWithAClearError()
        {
            using MessagingUser alice = new();
            using MessagingUser karen = new();
            using MessagingUser bob = new();
            PreKeyBundle bundle = bob.Messaging.CreatePreKeyBundle().Ok();
            alice.Messaging.InitializeSession("bob", bundle).Ok();
            karen.Messaging.InitializeSession("bob", bundle).Ok();
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "first").Ok()).Ok();

            bob.Messaging.ReceiveMessage("karen", karen.Messaging.SendMessage("bob", "second").Ok()).Fails(CryptoErrorCode.PreKeyUnavailable);
            Assert.False(bob.Messaging.HasSession("karen"));
        }

        [Fact]
        public void DuplicateMessage_IsRejectedAndDoesNoHarm()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] first = alice.Messaging.SendMessage("bob", "first").Ok();
            bob.Messaging.ReceiveMessage("alice", first).Ok();
            bob.Messaging.ReceiveMessage("alice", first).Fails(CryptoErrorCode.DuplicateMessage);

            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "answer").Ok()).Ok();
            byte[] second = alice.Messaging.SendMessage("bob", "second").Ok();
            bob.Messaging.ReceiveMessage("alice", second).Ok();
            bob.Messaging.ReceiveMessage("alice", second).Fails(CryptoErrorCode.DuplicateMessage);

            // The keys of the first chain are gone completely, so this one cannot even be recognized.
            bob.Messaging.ReceiveMessage("alice", first).Fails(CryptoErrorCode.AuthenticationFailed);

            for (int i = 0; i < 3; i++)
            {
                Assert.Equal($"{i}", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", $"{i}").Ok()).Ok());
            }
        }

        // Double Ratchet specification, section 3.5: changes are discarded when a message is not authentic.
        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void ManipulatedMessage_IsRejectedAndChangesNothing(CipherSuite suite, string provider)
        {
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();

            // The first message with the handshake, and one after a ratchet step.
            for (int round = 0; round < 2; round++)
            {
                byte[] message = alice.Messaging.SendMessage("bob", "original").Ok();
                Dictionary<string, byte[]> before = bob.Storage.Copy().Records.ToDictionary(pair => pair.Key, pair => pair.Value);
                int step = Math.Max(1, message.Length / 60);
                for (int position = 0; position < message.Length; position += step)
                {
                    byte[] forged = [.. message];
                    forged[position] ^= 0x40;
                    Assert.True(bob.Messaging.ReceiveMessage("alice", forged).IsFailure, $"Byte {position} is not protected.");
                    Assert.True(bob.Messaging.ReceiveMessage("alice", message[..position]).IsFailure, $"Truncation at {position} was accepted.");
                }

                Assert.True(bob.Messaging.ReceiveMessage("alice", [.. message, 0]).IsFailure);
                Assert.Equal(before.Count, bob.Storage.Records.Count);
                Assert.All(before, pair => Assert.Equal(pair.Value, bob.Storage.Records[pair.Key]));
                Assert.Equal("original", bob.Messaging.ReceiveMessage("alice", message).Ok());
                alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "answer").Ok()).Ok();
            }
        }

        [Fact]
        public void MessagesInAnyOrder_AreDecrypted()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            List<(string Text, byte[] Data)> messages = [];
            void Send(int count)
            {
                for (int i = 0; i < count; i++)
                {
                    string text = $"message {messages.Count}";
                    messages.Add((text, alice.Messaging.SendMessage("bob", text).Ok()));
                }
            }

            // Three sending chains, of which Bob first sees only the last message each.
            for (int chain = 0; chain < 3; chain++)
            {
                Send(5);
                Assert.Equal(messages[^1].Text, bob.Messaging.ReceiveMessage("alice", messages[^1].Data).Ok());
                alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "answer").Ok()).Ok();
            }

            foreach ((string text, byte[] data) in Enumerable.Reverse(messages).Where((_, index) => index % 5 != 0))
            {
                Assert.Equal(text, bob.Messaging.ReceiveMessage("alice", data).Ok());
                bob.Messaging.ReceiveMessage("alice", data).Fails(CryptoErrorCode.DuplicateMessage, CryptoErrorCode.AuthenticationFailed);
            }
        }

        [Fact]
        public void SkippedMessages_AreLimited()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new(configure: options => options.MaxSkippedMessages = 5);
            alice.Connect("alice", bob, "bob");
            byte[][] messages = [.. Enumerable.Range(0, 8).Select(i => alice.Messaging.SendMessage("bob", $"{i}").Ok())];
            bob.Messaging.ReceiveMessage("alice", messages[7]).Fails(CryptoErrorCode.TooManySkippedMessages);
            Assert.Equal("4", bob.Messaging.ReceiveMessage("alice", messages[4]).Ok());
            Assert.Equal("7", bob.Messaging.ReceiveMessage("alice", messages[7]).Ok());
            Assert.Equal("0", bob.Messaging.ReceiveMessage("alice", messages[0]).Ok());

            // When there is really no way to continue, the recipient starts a new session.
            byte[] last = Enumerable.Range(0, 8).Select(i => alice.Messaging.SendMessage("bob", $"{i}").Ok()).ToArray()[^1];
            bob.Messaging.ReceiveMessage("alice", last).Fails(CryptoErrorCode.TooManySkippedMessages);
            bob.Messaging.InitializeSession("alice", alice.Messaging.CreatePreKeyBundle().Ok()).Ok();
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "Please repeat").Ok()).Ok();
            Assert.Equal("repeated", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "repeated").Ok()).Ok());
        }

        /// <summary>The server deletes the messages of a user who was on holiday.</summary>
        [Fact]
        public void ManyLostMessages_DoNotEndASession()
        {
            using MessagingUser alice = new(CipherSuite.ClassicalP384);
            using MessagingUser bob = new(CipherSuite.ClassicalP384);
            alice.Connect("alice", bob, "bob");
            byte[][] messages = [.. Enumerable.Range(0, 3000).Select(i => alice.Messaging.SendMessage("bob", $"{i}").Ok())];
            Assert.Equal("2999", bob.Messaging.ReceiveMessage("alice", messages[2999]).Ok());
            Assert.Equal("1500", bob.Messaging.ReceiveMessage("alice", messages[1500]).Ok());

            // Only the keys of the newest 2000 are kept.
            bob.Messaging.ReceiveMessage("alice", messages[500]).Fails(CryptoErrorCode.DuplicateMessage);
        }

        [Fact]
        public void StoredMessageKeys_AreLimitedInNumberAndTime()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock, configure: options => options.MaxStoredMessageKeys = 3);
            alice.Connect("alice", bob, "bob");
            byte[][] messages = [.. Enumerable.Range(0, 7).Select(i => alice.Messaging.SendMessage("bob", $"{i}").Ok())];
            bob.Messaging.ReceiveMessage("alice", messages[5]).Ok();
            bob.Messaging.ReceiveMessage("alice", messages[1]).Fails(CryptoErrorCode.DuplicateMessage);
            Assert.Equal("2", bob.Messaging.ReceiveMessage("alice", messages[2]).Ok());

            clock.Advance(TimeSpan.FromDays(31));
            bob.Messaging.ReceiveMessage("alice", messages[6]).Ok();
            bob.Messaging.ReceiveMessage("alice", messages[3]).Fails(CryptoErrorCode.DuplicateMessage, CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void Headers_AreEncrypted()
        {
            using MessagingUser alice = new(CipherSuite.ClassicalP384);
            using MessagingUser bob = new(CipherSuite.ClassicalP384);
            alice.Connect("alice", bob, "bob");
            byte[] first = alice.Messaging.SendMessage("bob", "same").Ok();
            byte[] second = alice.Messaging.SendMessage("bob", "same").Ok();

            // Both messages have the same ratchet key. Without header encryption they would share a long run of bytes.
            int equal = first.Zip(second).Count(pair => pair.First == pair.Second);
            Assert.Equal(first.Length, second.Length);
            Assert.True(equal < 40, $"{equal} of {first.Length} bytes are equal.");
        }

        [Fact]
        public void MessageLength_IsHiddenInSteps()
        {
            using MessagingUser alice = new(CipherSuite.ClassicalP384);
            using MessagingUser bob = new(CipherSuite.ClassicalP384);
            alice.Connect("alice", bob, "bob");
            Assert.Equal(alice.Messaging.SendMessage("bob", "yes").Ok().Length, alice.Messaging.SendMessage("bob", "certainly not").Ok().Length);
        }

        [Fact]
        public void SimultaneousStart_EndsInAWorkingConversation()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            bob.Messaging.InitializeSession("alice", alice.Messaging.CreatePreKeyBundle().Ok()).Ok();
            for (int i = 0; i < 4; i++)
            {
                byte[] fromAlice = alice.Messaging.SendMessage("bob", $"a{i}").Ok();
                byte[] fromBob = bob.Messaging.SendMessage("alice", $"b{i}").Ok();
                Assert.Equal($"a{i}", bob.Messaging.ReceiveMessage("alice", fromAlice).Ok());
                Assert.Equal($"b{i}", alice.Messaging.ReceiveMessage("bob", fromBob).Ok());
            }
        }

        [Fact]
        public void NewSession_LeavesOldMessagesReadable()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new(configure: options => options.MaxArchivedSessions = 1);
            alice.Connect("alice", bob, "bob");
            byte[] late = alice.Messaging.SendMessage("bob", "late").Ok();
            alice.Connect("alice", bob, "bob");
            Assert.Equal(2, bob.Messaging.GetSessionInfo("alice").Ok().SessionCount);
            Assert.Equal("late", bob.Messaging.ReceiveMessage("alice", late).Ok());
            alice.Connect("alice", bob, "bob");
            Assert.Equal(2, bob.Messaging.GetSessionInfo("alice").Ok().SessionCount);
        }

        [Fact]
        public void SafetyNumbers_AreEqualOnBothSides()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            string number = alice.Messaging.GetSafetyNumber("bob").Ok();
            Assert.Equal(number, bob.Messaging.GetSafetyNumber("alice").Ok());
            Assert.Matches("^([0-9]{5} ){11}[0-9]{5}$", number);

            Assert.False(alice.Messaging.IsVerified("bob"));
            alice.Messaging.VerifySafetyNumber("bob", number.Replace('1', '2').Replace('0', '3')).Fails(CryptoErrorCode.AuthenticationFailed);
            alice.Messaging.VerifySafetyNumber("bob", number.Replace(" ", string.Empty)).Ok();
            Assert.True(alice.Messaging.IsVerified("bob"));
            alice.Connect("alice", bob, "bob");
            Assert.True(alice.Messaging.IsVerified("bob"));
        }

        [Fact]
        public void ChangedIdentity_IsNoticedOnBothPaths()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            using MessagingUser mallory = new();
            alice.Connect("alice", bob, "bob");
            alice.Messaging.VerifySafetyNumber("bob", alice.Messaging.GetSafetyNumber("bob").Ok()).Ok();

            // As initiator, with a bundle of somebody else.
            alice.Messaging.InitializeSession("bob", mallory.Messaging.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.IdentityChanged);

            // As responder, with a message of somebody else.
            mallory.Messaging.InitializeSession("alice", alice.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = mallory.Messaging.SendMessage("alice", "I am Bob").Ok();
            alice.Messaging.ReceiveMessage("bob", message).Fails(CryptoErrorCode.IdentityChanged);

            // The old session still works, and the old verification still holds.
            Assert.Equal("still here", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "still here").Ok()).Ok());
            Assert.True(alice.Messaging.IsVerified("bob"));

            string pending = alice.Messaging.GetPendingSafetyNumber("bob").Ok();
            Assert.NotEqual(alice.Messaging.GetSafetyNumber("bob").Ok(), pending);
            alice.Messaging.AcceptNewIdentity("bob", alice.Messaging.GetSafetyNumber("bob").Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            alice.Messaging.AcceptNewIdentity("bob", pending).Ok();
            Assert.False(alice.Messaging.IsVerified("bob"));

            // The rejected message was not used up.
            Assert.Equal("I am Bob", alice.Messaging.ReceiveMessage("bob", message).Ok());
            Assert.Equal(pending, mallory.Messaging.GetSafetyNumber("alice").Ok());
        }

        [Fact]
        public void ManipulatedBundle_IsRejected()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            byte[] bundle = bob.Messaging.CreatePreKeyBundle().Ok().ToBytes();
            int step = bundle.Length / 50;
            for (int position = 0; position < bundle.Length; position += step)
            {
                byte[] forged = [.. bundle];
                forged[position] ^= 1;
                CryptoResult<PreKeyBundle> parsed = PreKeyBundle.FromBytes(forged);
                Assert.True(
                    parsed.IsFailure || alice.Messaging.InitializeSession("bob", parsed.Value).IsFailure,
                    $"Byte {position} of the bundle is not protected.");
            }

            alice.Messaging.InitializeSession("bob", PreKeyBundle.FromBytes(bundle).Ok()).Ok();
        }

        [Fact]
        public void Publication_GivesEveryContactAnotherKey()
        {
            using MessagingUser bob = new();
            PreKeyPublication publication = PreKeyPublication.FromBytes(bob.Messaging.CreatePreKeyPublication(2).Ok().ToBytes()).Ok();
            Assert.Equal(2, publication.RemainingOneTimePreKeys);
            publication.Merge(bob.Messaging.CreatePreKeyPublication(1).Ok()).Ok();
            Assert.Equal(3, publication.RemainingOneTimePreKeys);

            for (int i = 0; i < 4; i++)
            {
                using MessagingUser contact = new();
                PreKeyBundle bundle = publication.TakeBundle();
                Assert.Equal(i < 3, bundle.HasOneTimePreKey);
                contact.Messaging.InitializeSession("bob", bundle).Ok();
                Assert.Equal("hi", bob.Messaging.ReceiveMessage($"contact{i}", contact.Messaging.SendMessage("bob", "hi").Ok()).Ok());
            }

            Assert.Equal(0, bob.Messaging.UnusedOneTimePreKeys);
            using MessagingUser other = new();
            publication.Merge(other.Messaging.CreatePreKeyPublication(1).Ok()).Fails(CryptoErrorCode.IdentityChanged);
        }

        [Fact]
        public void HandshakeWithoutOneTimeKey_CannotBeReplayed()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyPublication(0).Ok().TakeBundle()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "pay 100").Ok();
            bob.Messaging.ReceiveMessage("alice", message).Ok();
            bob.Messaging.ReceiveMessage("alice", message).Fails(CryptoErrorCode.DuplicateMessage);

            bob.Messaging.ForgetPeer("alice").Ok();
            bob.Restart();
            bob.Messaging.ReceiveMessage("alice", message).Fails(CryptoErrorCode.DuplicateMessage);
        }

        [Fact]
        public void SignedPreKeys_AreRotatedAndExpire()
        {
            TestClock clock = new();
            using MessagingUser bob = new(clock: clock);
            using MessagingUser early = new(clock: clock);
            using MessagingUser late = new(clock: clock);
            PreKeyBundle first = bob.Messaging.CreatePreKeyBundle().Ok();
            Assert.Equal(first.SignedPreKey.Id, bob.Messaging.CreatePreKeyBundle().Ok().SignedPreKey.Id);
            early.Messaging.InitializeSession("bob", first).Ok();
            late.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();

            clock.Advance(TimeSpan.FromDays(8));
            Assert.NotEqual(first.SignedPreKey.Id, bob.Messaging.CreatePreKeyBundle().Ok().SignedPreKey.Id);
            bob.Messaging.ReceiveMessage("early", early.Messaging.SendMessage("bob", "in time").Ok()).Ok();

            clock.Advance(TimeSpan.FromDays(21));
            byte[] message = late.Messaging.SendMessage("bob", "too late").Ok();
            clock.Advance(TimeSpan.FromDays(10));
            bob.Messaging.CreatePreKeyBundle().Ok();
            bob.Messaging.ReceiveMessage("late", message).Fails(CryptoErrorCode.PreKeyUnavailable);
        }

        [Fact]
        public void UnansweredSession_ExpiresForSending()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser bob = new(clock: clock);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            alice.Messaging.SendMessage("bob", "hello?").Ok();
            clock.Advance(TimeSpan.FromDays(31));
            alice.Messaging.SendMessage("bob", "hello?").Fails(CryptoErrorCode.NoSession);
        }

        [Fact]
        public void Restart_KeepsIdentityPreKeysAndSessions()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            using MessagingUser carol = new();
            PreKeyBundle forCarol = bob.Messaging.CreatePreKeyBundle().Ok();
            alice.Connect("alice", bob, "bob");
            byte[] skipped = alice.Messaging.SendMessage("bob", "skipped").Ok();
            bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "next").Ok()).Ok();
            string number = bob.Messaging.GetSafetyNumber("alice").Ok();

            for (int i = 0; i < 4; i++)
            {
                alice.Restart();
                bob.Restart();
                Assert.Equal("x", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "x").Ok()).Ok());
                Assert.Equal("y", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "y").Ok()).Ok());
            }

            Assert.Equal("skipped", bob.Messaging.ReceiveMessage("alice", skipped).Ok());
            Assert.Equal(number, bob.Messaging.GetSafetyNumber("alice").Ok());
            carol.Messaging.InitializeSession("bob", forCarol).Ok();
            bob.Messaging.ReceiveMessage("carol", carol.Messaging.SendMessage("bob", "hi").Ok()).Ok();
            Assert.Equal(["alice", "carol"], bob.Messaging.ListPeers().OrderBy(name => name));
        }

        [Fact]
        public void Storage_IsEncryptedAndAuthenticated()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice@example.com", bob, "bob@example.com");
            byte[] identity = alice.Messaging.ExportIdentity().Ok();
            byte[] secret = identity[^64..^8];
            Assert.All(alice.Storage.Records, record => Assert.Equal(-1, record.Value.AsSpan().IndexOf(secret)));
            Assert.All(alice.Storage.Records, record => Assert.Equal(-1, record.Value.AsSpan().IndexOf("bob@example.com"u8)));
            Assert.DoesNotContain(alice.Storage.Records.Keys, name => name.Contains("bob@example.com"));

            SecureMessagingOptions options = new() { CryptoProvider = TestSetup.DefaultProvider, SessionStorage = alice.Storage, StorageKey = [.. Enumerable.Repeat((byte)1, 32)] };
            Assert.Throws<InvalidOperationException>(() => new SecureMessaging(options));

            // Two records cannot be exchanged.
            TestStorage swapped = alice.Storage.Copy();
            string[] names = [.. swapped.Records.Keys.OrderBy(name => name)];
            (swapped.Records[names[0]], swapped.Records[names[1]]) = (swapped.Records[names[1]], swapped.Records[names[0]]);
            options.StorageKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
            options.SessionStorage = swapped;
            Assert.Throws<InvalidOperationException>(() => new SecureMessaging(options));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public void FailingStorage_ChangesNothing(int writes)
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] first = alice.Messaging.SendMessage("bob", "first").Ok();

            // The first message changes four records: the session, the index, the used handshakes and the pre-keys.
            bob.Storage.WritesUntilFailure = writes;
            bob.Messaging.ReceiveMessage("alice", first).Fails(CryptoErrorCode.StorageFailed);
            Assert.False(bob.Messaging.HasSession("alice"));
            bob.Restart();
            Assert.False(bob.Messaging.HasSession("alice"));
            Assert.Equal("first", bob.Messaging.ReceiveMessage("alice", first).Ok());

            bob.Storage.WritesUntilFailure = 0;
            bob.Messaging.SendMessage("alice", "lost").Fails(CryptoErrorCode.StorageFailed);
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "answer").Ok()).Ok();
            byte[] second = alice.Messaging.SendMessage("bob", "second").Ok();
            bob.Storage.WritesUntilFailure = 0;
            bob.Messaging.ReceiveMessage("alice", second).Fails(CryptoErrorCode.StorageFailed);
            Assert.Equal("second", bob.Messaging.ReceiveMessage("alice", second).Ok());
        }

        [Fact]
        public async Task ConcurrentUse_LosesNothing()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            byte[][] messages = await Task.WhenAll(Enumerable.Range(0, 200)
                .Select(i => Task.Run(() => alice.Messaging.SendMessage("bob", $"{i}").Ok(), TestContext.Current.CancellationToken)));
            string[] texts = await Task.WhenAll(messages
                .Select(message => Task.Run(() => bob.Messaging.ReceiveMessage("alice", message).Ok(), TestContext.Current.CancellationToken)));
            Assert.Equal(200, texts.Distinct().Count());
        }

        [Fact]
        public void Identity_CanBeExportedAndImported()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            byte[] identity = alice.Messaging.ExportIdentity().Ok();
            alice.Messaging.ImportIdentity(identity).Fails(CryptoErrorCode.InvalidArgument);

            using SecureMessaging device = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            device.CreatePreKeyBundle().Fails(CryptoErrorCode.NoIdentity);
            device.ImportIdentity(identity).Ok();
            device.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            Assert.Equal("new device", bob.Messaging.ReceiveMessage("alice", device.SendMessage("bob", "new device").Ok()).Ok());
        }

        [Fact]
        public void WrongUse_FailsWithAClearError()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.SendMessage("bob", "x").Fails(CryptoErrorCode.NoSession);
            alice.Messaging.CreateIdentity().Fails(CryptoErrorCode.InvalidArgument);
            alice.Messaging.InitializeSession("alice", alice.Messaging.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.InvalidArgument);
            alice.Messaging.InitializeSession(string.Empty, bob.Messaging.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.InvalidArgument);
            alice.Messaging.InitializeSession("bob", null!).Fails(CryptoErrorCode.InvalidArgument);
            alice.Messaging.ReceiveMessage("bob", null!).Fails(CryptoErrorCode.InvalidArgument);
            alice.Messaging.ReceiveMessage("bob", []).Fails(CryptoErrorCode.InvalidFormat);

            using MessagingUser classical = new(CipherSuite.ClassicalP384);
            classical.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.InvalidFormat);

            alice.Connect("alice", bob, "bob");
            Assert.True(alice.Messaging.DeleteSession("bob").Ok());
            Assert.False(alice.Messaging.HasSession("bob"));
            Assert.False(alice.Messaging.DeleteSession("bob").Ok());

            alice.Messaging.Dispose();
            Assert.Throws<ObjectDisposedException>(() => alice.Messaging.SendMessage("bob", "x"));
            Assert.Throws<ArgumentException>(() => new SecureMessaging(new SecureMessagingOptions { SessionStorage = new TestStorage() }));
            Assert.Throws<ArgumentOutOfRangeException>(() => new SecureMessaging(new SecureMessagingOptions { MaxSkippedMessages = -1 }));
        }

        [Fact]
        public void MissingAlgorithm_IsReportedInsteadOfUsingAWeakerSuite()
        {
            Assert.SkipWhen(DotNetCryptoProvider.IsPostQuantumSupported, "The platform has ML-KEM.");
            PlatformNotSupportedException exception = Assert.Throws<PlatformNotSupportedException>(() => new SecureMessaging());
            Assert.Contains("Lucinda.BouncyCastle", exception.Message);
            Assert.Throws<PlatformNotSupportedException>(() => new EndToEndEncryption());
        }

        /// <summary>
        /// All messages of a session have the same size, so nobody sees when keys are exchanged. The sizes are in the README.
        /// </summary>
        [Theory]
        [InlineData(CipherSuite.P384MLKem1024, 2333, 472)]
        [InlineData(CipherSuite.X25519MLKem768, 1772, 408)]
        [InlineData(CipherSuite.ClassicalP384, 637, 344)]
        public void MessageSizes_AreConstantAndAsDocumented(CipherSuite suite, int first, int later)
        {
            string provider = suite == CipherSuite.X25519MLKem768 || OperatingSystem.IsBrowser() ? TestSetup.Managed : TestSetup.DefaultProvider.Name;
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            Assert.Equal(first, message.Length);
            bob.Messaging.ReceiveMessage("alice", message).Ok();
            for (int i = 0; i < 70; i++)
            {
                message = bob.Messaging.SendMessage("alice", new string('b', i)).Ok();
                Assert.Equal(later, message.Length);
                alice.Messaging.ReceiveMessage("bob", message).Ok();
                message = alice.Messaging.SendMessage("bob", new string('a', i)).Ok();
                Assert.Equal(later, message.Length);
                bob.Messaging.ReceiveMessage("alice", message).Ok();
            }

            Assert.True(suite == CipherSuite.ClassicalP384 || alice.Messaging.GetSessionInfo("bob").Ok().PostQuantumExchanges >= 2);
        }

        private sealed class BrowserProvider : ICryptoProvider
        {
            public string Name => "browser";

            public IAesCbc? GetAesCbc()
            {
                return AesCbc.Instance;
            }

            public IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm)
            {
                return algorithm == KeyAgreementAlgorithm.EcdhP384 ? P384.Agreement : null;
            }

            public IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm)
            {
                return BouncyCastleCryptoProvider.Instance.GetKeyEncapsulation(algorithm);
            }

            public ISignatureScheme? GetSignature(SignatureAlgorithm algorithm)
            {
                return algorithm == SignatureAlgorithm.EcdsaP384 ? P384.Signature : BouncyCastleCryptoProvider.Instance.GetSignature(algorithm);
            }
        }
    }
}
