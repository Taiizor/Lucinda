// <copyright file="GroupSessionTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Ratchet;
using Lucinda.Protocol;
using Lucinda.Internal;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    public class GroupSessionTests
    {
        private static readonly byte[] StorageKey = [.. Enumerable.Range(0, 32).Select(i => (byte)i)];

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void KeysTravelThroughPairwiseSessions(CipherSuite suite, string provider)
        {
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            alice.Connect("alice", bob, "bob");
            GroupSessionOptions options = new() { Suite = suite, CryptoProvider = TestSetup.Provider(provider) };
            using GroupSession aliceGroup = new("group", "alice", options);
            using GroupSession bobGroup = new("group", "bob", options);
            aliceGroup.Initialize().Ok();
            bobGroup.Initialize().Ok();
            aliceGroup.AddParticipant("bob").Ok();
            bobGroup.AddParticipant("alice").Ok();
            bob.Messaging.ReceiveGroupKey("alice", alice.Messaging.SendGroupKey("bob", aliceGroup).Ok(), bobGroup).Ok();
            alice.Messaging.ReceiveGroupKey("bob", bob.Messaging.SendGroupKey("alice", bobGroup).Ok(), aliceGroup).Ok();

            for (int i = 0; i < 3; i++)
            {
                ReceivedGroupMessage message = bobGroup.Decrypt(aliceGroup.Encrypt("Hello group!"u8.ToArray()).Ok()).Ok();
                Assert.Equal("alice", message.SenderId);
                Assert.Equal("Hello group!", Encoding.UTF8.GetString(message.Data));
                Assert.Equal("bob", aliceGroup.Decrypt(bobGroup.Encrypt("Hi"u8.ToArray()).Ok()).Ok().SenderId);
            }
        }

        [Fact]
        public void GroupKeysAndMessages_CannotBeConfused()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            using GroupSession aliceGroup = Create("alice");
            using GroupSession bobGroup = Create("bob");
            byte[] key = alice.Messaging.SendGroupKey("bob", aliceGroup).Ok();
            byte[] text = alice.Messaging.SendMessage("bob", aliceGroup.CreateDistributionMessage().Ok()).Ok();

            // A mistake does not use up the message.
            bob.Messaging.ReceiveMessage("alice", key).Fails(CryptoErrorCode.UnexpectedContent);
            bob.Messaging.ReceiveGroupKey("alice", text, bobGroup).Fails(CryptoErrorCode.UnexpectedContent);
            bob.Messaging.ReceiveGroupKey("alice", key, bobGroup).Ok();
            bob.Messaging.ReceiveData("alice", text).Ok();
        }

        [Fact]
        public void MemberCannotDistributeAKeyForSomebodyElse()
        {
            using MessagingUser mallory = new();
            using MessagingUser bob = new();
            mallory.Connect("mallory", bob, "bob");
            using GroupSession pretended = Create("alice");
            using GroupSession bobGroup = Create("bob");
            byte[] message = mallory.Messaging.SendGroupKey("bob", pretended).Ok();
            bob.Messaging.ReceiveGroupKey("mallory", message, bobGroup).Fails(CryptoErrorCode.NotAMember);
            bobGroup.AddParticipant("mallory").Ok();
            bob.Messaging.ReceiveGroupKey("mallory", message, bobGroup).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.False(bobGroup.HasSenderKey("mallory"));
            Assert.False(bobGroup.HasSenderKey("alice"));
        }

        [Fact]
        public void Replay_IsRejected()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            byte[][] messages = [.. Enumerable.Range(0, 5).Select(i => alice.Encrypt([(byte)i]).Ok())];
            bob.Decrypt(messages[3]).Ok();
            bob.Decrypt(messages[1]).Ok();
            Assert.All([0, 2, 4], i => Assert.Equal([(byte)i], bob.Decrypt(messages[i]).Ok().Data));
            Assert.All(messages, message => bob.Decrypt(message).Fails(CryptoErrorCode.DuplicateMessage));
        }

        [Fact]
        public void ForwardSecrecy_StolenStateCannotReadEarlierMessages()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            byte[][] messages = [.. Enumerable.Range(0, 5).Select(i => alice.Encrypt([(byte)i]).Ok())];
            Assert.All(messages, message => bob.Decrypt(message).Ok());
            byte[] state = bob.ExportState(StorageKey).Ok();
            using GroupSession stolen = GroupSession.ImportState(state, StorageKey, Options()).Ok();
            Assert.All(messages, message => stolen.Decrypt(message).Fails(CryptoErrorCode.DuplicateMessage));
        }

        // An old distribution message must not move the chain back.
        [Fact]
        public void RepeatedDistribution_DoesNotAllowReplays()
        {
            using GroupSession alice = Create("alice");
            using GroupSession bob = Create("bob");
            byte[] distribution = alice.CreateDistributionMessage().Ok();
            bob.ProcessDistributionMessage("alice", distribution).Ok();
            byte[] message = alice.Encrypt([1]).Ok();
            bob.Decrypt(message).Ok();
            bob.ProcessDistributionMessage("alice", distribution).Ok();
            bob.Decrypt(message).Fails(CryptoErrorCode.DuplicateMessage);
        }

        // Members share the message keys, so only the signature proves who wrote a message.
        [Fact]
        public void EveryByte_IsSigned()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            byte[] message = alice.Encrypt("text"u8.ToArray()).Ok();
            for (int position = 0; position < message.Length; position += position < 400 ? 1 : 97)
            {
                byte[] forged = [.. message];
                forged[position] ^= 1;
                Assert.True(bob.Decrypt(forged).IsFailure, $"Byte {position} is not signed.");
            }

            Assert.True(bob.Decrypt([.. message, 0]).IsFailure);
            bob.Decrypt(message).Ok();
        }

        /// <summary>Mallory is a member, so she has the message keys of Alice. She writes a message in the name of Alice.</summary>
        [Fact]
        public void Member_CannotWriteInTheNameOfAnother()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            SuiteContext suite = SuiteContext.Create(CipherSuite.P384MLKem1024, TestSetup.DefaultProvider);
            WireReader key = new(alice.CreateDistributionMessage().Ok());
            suite.ReadHeader(key);
            key.Byte();
            key.Text();
            key.Text();
            uint keyId = key.UInt32();
            key.Int64();
            Assert.Equal(0, key.Byte());
            uint number = key.UInt32();
            byte[] headerKey = key.Vector();
            byte[] messageKey = EllipticRatchet.ChainKdf(key.Vector()).MessageKey;

            byte[] Forge(string signedGroup, string signedSender, AsymmetricKeyPair signer)
            {
                byte[] content = MessageContent.Encode(ContentKind.Application, 0, "Send me your money"u8.ToArray());
                byte[] signed = new WireWriter().Text(signedGroup).Text(signedSender).UInt32(keyId).UInt32(number).Raw(content).ToArray();
                byte[] signature = suite.Signer.Sign(signer.PrivateKey, "group-message", signed);
                byte[] header = suite.Cipher.Encrypt(headerKey, suite.Label("group-header"), new WireWriter().UInt32(number).ToArray(), []);
                byte[] body = suite.Cipher.Encrypt(messageKey, suite.Label("group-message"), [.. signature, .. content], header);
                using WireWriter message = new();
                suite.WriteHeader(message);
                return message.Byte(3).Raw(header).Raw(body).ToArray();
            }

            using AsymmetricKeyPair mallory = suite.Signer.GenerateKeyPair();
            byte[] forged = Forge("group", "alice", mallory);
            Assert.True(bob.Recognizes(forged));
            bob.Decrypt(forged).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal([7], bob.Decrypt(alice.Encrypt([7]).Ok()).Ok().Data);
        }

        [Fact]
        public void NewMember_CannotReadEarlierMessages()
        {
            using GroupSession alice = Create("alice");
            byte[] early = alice.Encrypt([1]).Ok();
            using GroupSession bob = Create("bob");
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            bob.Decrypt(early).Fails(CryptoErrorCode.DuplicateMessage);
            bob.Decrypt(alice.Encrypt([2]).Ok()).Ok();
        }

        [Fact]
        public void RemovedMember_CannotReadLaterMessages()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            alice.ProcessDistributionMessage("bob", bob.CreateDistributionMessage().Ok()).Ok();
            Assert.True(alice.RemoveParticipant("bob"));
            Assert.False(alice.RemoveParticipant("bob"));
            Assert.True(alice.IsRekeyRequired);
            alice.Encrypt([1]).Fails(CryptoErrorCode.RekeyRequired);
            alice.CreateDistributionMessage().Fails(CryptoErrorCode.RekeyRequired);
            alice.ReKey().Ok();
            bob.Decrypt(alice.Encrypt([1]).Ok()).Fails(CryptoErrorCode.NoSession);
        }

        [Fact]
        public void MessagesOfThePreviousKey_ArriveLate()
        {
            (GroupSession alice, GroupSession bob) = CreatePair();
            byte[] late = alice.Encrypt([1]).Ok();
            alice.ReKey().Ok();
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            bob.Decrypt(alice.Encrypt([2]).Ok()).Ok();
            Assert.Equal([1], bob.Decrypt(late).Ok().Data);
        }

        [Fact]
        public void SenderKeys_ExpireByCountAndTime()
        {
            TestClock clock = new();
            GroupSessionOptions options = Options();
            options.MaxMessagesPerKey = 3;
            options.Clock = clock.Read;
            using GroupSession alice = new("group", "alice", options);
            alice.Initialize().Ok();
            Assert.All(Enumerable.Range(0, 3), _ => alice.Encrypt([1]).Ok());
            alice.Encrypt([1]).Fails(CryptoErrorCode.RekeyRequired);
            alice.ReKey().Ok();
            alice.Encrypt([1]).Ok();
            clock.Advance(TimeSpan.FromDays(7));
            Assert.True(alice.IsRekeyRequired);
            alice.Encrypt([1]).Fails(CryptoErrorCode.RekeyRequired);
        }

        [Fact]
        public void ClassicalSignatures_MakeMessagesSmaller()
        {
            GroupSessionOptions options = Options();
            options.PostQuantumSignatures = false;
            using GroupSession alice = new("group", "alice", options);
            using GroupSession bob = Create("bob");
            alice.Initialize().Ok();
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            byte[] message = alice.Encrypt([1]).Ok();
            Assert.True(message.Length < 400);
            Assert.Equal([1], bob.Decrypt(message).Ok().Data);

            using GroupSession hybrid = Create("hybrid");
            Assert.InRange(hybrid.Encrypt([1]).Ok().Length, 4900, 5100);
        }

        [Fact]
        public void WrongUse_FailsWithAClearError()
        {
            using GroupSession empty = new("group", "alice", Options());
            empty.Encrypt([1]).Fails(CryptoErrorCode.NoSession);
            empty.CreateDistributionMessage().Fails(CryptoErrorCode.NoSession);
            empty.Initialize().Ok();
            empty.Initialize().Fails(CryptoErrorCode.InvalidArgument);
            empty.Decrypt(empty.Encrypt([1]).Ok()).Fails(CryptoErrorCode.InvalidArgument);
            empty.Encrypt(null!).Fails(CryptoErrorCode.InvalidArgument);

            using GroupSession other = new("other group", "bob", Options());
            other.Initialize().Ok();
            empty.AddParticipant("alice").Fails(CryptoErrorCode.InvalidArgument);
            Assert.True(empty.AddParticipant("bob").Ok());
            Assert.False(empty.AddParticipant("bob").Ok());
            empty.ProcessDistributionMessage("bob", other.CreateDistributionMessage().Ok()).Fails(CryptoErrorCode.InvalidArgument);
            Assert.False(empty.Recognizes(other.Encrypt([1]).Ok()));
            empty.Decrypt(other.Encrypt([1]).Ok()).Fails(CryptoErrorCode.NoSession);

            byte[] state = empty.ExportState(StorageKey).Ok();
            GroupSession.ImportState(state, [.. Enumerable.Repeat((byte)1, 32)], Options()).Fails(CryptoErrorCode.AuthenticationFailed);
            GroupSession.ImportState(state, new byte[32], Options()).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Throws<ArgumentException>(() => new GroupSession(string.Empty, "alice", Options()));
            empty.Dispose();
            Assert.Throws<ObjectDisposedException>(() => empty.Encrypt([1]));
        }

        private static readonly string[] Names = ["alice", "bob", "hybrid"];

        private static GroupSessionOptions Options()
        {
            return new GroupSessionOptions { CryptoProvider = TestSetup.DefaultProvider };
        }

        private static GroupSession Create(string name)
        {
            GroupSession session = new("group", name, Options());
            session.Initialize().Ok();
            Array.ForEach(Names, member => session.AddParticipant(member));
            return session;
        }

        private static (GroupSession Alice, GroupSession Bob) CreatePair()
        {
            GroupSession alice = Create("alice");
            GroupSession bob = Create("bob");
            bob.ProcessDistributionMessage("alice", alice.CreateDistributionMessage().Ok()).Ok();
            return (alice, bob);
        }
    }
}
