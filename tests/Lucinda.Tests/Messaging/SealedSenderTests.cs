// <copyright file="SealedSenderTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// The transport sees neither who sent a message nor which messages have the same sender.
    /// </summary>
    public class SealedSenderTests
    {
        private static readonly SenderCertificateIssuer Issuer = new(provider: TestSetup.DefaultProvider) { Clock = () => new TestClock().Now };
        private static readonly AsymmetricKeyPair ServerKey = Issuer.GenerateKeyPair().Ok();

        [Fact]
        public void CertifiedSender_IsKnownToTheRecipientOnly()
        {
            using MessagingUser alice = Certified("alice");
            using MessagingUser bob = Certified("bob");
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] first = alice.Messaging.SendMessage("bob", "Hi, I am new").Ok();
            SealedSender sender = bob.Messaging.IdentifySender(first).Ok();
            Assert.Null(sender.PeerId);
            Assert.Equal("alice", sender.CertifiedName);

            SealedMessage message = bob.Messaging.ReceiveSealed(first).Ok();
            Assert.Equal("alice", message.PeerId);
            Assert.Equal("Hi, I am new", Encoding.UTF8.GetString(message.Data));
            Assert.Null(message.GroupId);
            bob.Messaging.ReceiveSealed(first).Fails(CryptoErrorCode.DuplicateMessage);
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("bob", alice.Messaging.ReceiveSealed(bob.Messaging.SendMessage("alice", "x").Ok()).Ok().PeerId);
                byte[] later = alice.Messaging.SendMessage("bob", "y").Ok();
                Assert.Equal("alice", bob.Messaging.IdentifySender(later).Ok().PeerId);
                Assert.Equal("alice", bob.Messaging.ReceiveSealed(later).Ok().PeerId);
            }
        }

        [Fact]
        public void Messages_RevealNothingAboutTheSender()
        {
            using MessagingUser alice = Certified("alice@example.com");
            using MessagingUser bob = Certified("bob@example.com");
            alice.Messaging.InitializeSession("bob@example.com", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] identity = alice.Messaging.ExportIdentity().Ok();
            byte[] publicKeys = alice.Messaging.CreatePreKeyPublication(0).Ok().ToBytes();
            byte[][] secrets =
            [
                "alice@example.com"u8.ToArray(),
                "bob@example.com"u8.ToArray(),
                .. Enumerable.Range(0, publicKeys.Length / 16).Select(i => publicKeys[(i * 16)..((i + 1) * 16)]).Where(part => part.Distinct().Count() > 8),
            ];

            byte[] first = alice.Messaging.SendMessage("bob@example.com", "x").Ok();
            AssertHides(first, secrets);
            Assert.Equal(-1, first.AsSpan().IndexOf(identity.AsSpan(8, 40)));
            bob.Messaging.ReceiveSealed(first).Ok();
            alice.Messaging.ReceiveSealed(bob.Messaging.SendMessage("alice@example.com", "x").Ok()).Ok();
            byte[][] later = [.. Enumerable.Range(0, 5).Select(_ => alice.Messaging.SendMessage("bob@example.com", "x").Ok())];
            Array.ForEach(later, message => AssertHides(message, secrets));
            AssertUnlinkable(later);
        }

        [Fact]
        public void GroupMessages_RevealNeitherGroupNorSender()
        {
            using MessagingUser alice = Certified("alice@example.com");
            using MessagingUser bob = Certified("bob@example.com");
            using GroupSession aliceGroup = Group("alice@example.com", "bob@example.com");
            using GroupSession bobGroup = Group("bob@example.com", "alice@example.com");
            alice.Messaging.InitializeSession("bob@example.com", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();

            byte[] key = alice.Messaging.SendGroupKey("bob@example.com", aliceGroup).Ok();
            bob.Messaging.ReceiveSealed(key).Fails(CryptoErrorCode.NotAMember);
            SealedMessage received = bob.Messaging.ReceiveSealed(key, id => id == "book club" ? bobGroup : null).Ok();
            Assert.Equal("book club", received.GroupId);
            Assert.Empty(received.Data);

            byte[][] messages = [.. Enumerable.Range(0, 5).Select(_ => aliceGroup.Encrypt([1, 2, 3]).Ok())];
            foreach (byte[] message in messages)
            {
                AssertHides(message, ["alice@example.com"u8.ToArray(), "bob@example.com"u8.ToArray(), "book club"u8.ToArray()]);
                Assert.True(bobGroup.Recognizes(message));
                Assert.False(aliceGroup.Recognizes(message));
                Assert.Equal("alice@example.com", bobGroup.Decrypt(message).Ok().SenderId);
            }

            AssertUnlinkable(messages);
            Assert.False(bobGroup.Recognizes([]));
        }

        [Fact]
        public void UnknownSender_NeedsAName()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            bob.Messaging.ReceiveSealed(message).Fails(CryptoErrorCode.UnknownSender);
            Assert.Equal(new SealedSender(null, null), bob.Messaging.IdentifySender(message).Ok());
            Assert.Empty(bob.Messaging.ListPeers());

            Assert.Equal("x", bob.Messaging.ReceiveMessage("alice", message).Ok());
            Assert.Equal("alice", bob.Messaging.ReceiveSealed(alice.Messaging.SendMessage("bob", "y").Ok()).Ok().PeerId);

            // Bob knows the identity, so a new session needs no name either.
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            Assert.Equal("alice", bob.Messaging.ReceiveSealed(alice.Messaging.SendMessage("bob", "z").Ok()).Ok().PeerId);
            bob.Messaging.IdentifySender([1, 2, 3]).Fails(CryptoErrorCode.InvalidFormat);
        }

        [Fact]
        public void Certificate_OnlyWorksForItsIdentityTimeAndServer()
        {
            TestClock clock = new();
            using MessagingUser alice = new(clock: clock);
            using MessagingUser mallory = new(clock: clock);
            using AsymmetricKeyPair otherServer = Issuer.GenerateKeyPair().Ok();
            SenderCertificate valid = Issue(alice, "alice", ServerKey);
            Assert.Equal("alice", valid.UserId);
            Assert.Equal(clock.Now.AddDays(1), valid.ExpiresAt);

            Assert.Equal("alice", CertifiedName(alice, valid, clock));
            Assert.Null(CertifiedName(mallory, valid, clock));
            Assert.Null(CertifiedName(alice, Issue(alice, "alice", otherServer), clock));
            byte[] changed = valid.ToBytes();
            changed[10] ^= 1;
            Assert.Null(CertifiedName(alice, SenderCertificate.FromBytes(changed).Ok(), clock));
            clock.Advance(TimeSpan.FromDays(1));
            Assert.Null(CertifiedName(alice, valid, clock));

            SenderCertificate.FromBytes(valid.ToBytes()[..^1]).Fails(CryptoErrorCode.InvalidFormat);
            SenderCertificate.FromBytes(null!).Fails(CryptoErrorCode.InvalidArgument);
            Issuer.Issue("alice", alice.Messaging.CreatePreKeyPublication(0).Ok(), alice.Messaging.ClaimName("alice").Ok(), ServerKey.PrivateKey, TimeSpan.Zero).Fails(CryptoErrorCode.InvalidArgument);
            Issuer.Issue(string.Empty, alice.Messaging.CreatePreKeyPublication(0).Ok(), alice.Messaging.ClaimName("alice").Ok(), ServerKey.PrivateKey, TimeSpan.FromDays(1)).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void CertifiedName_CannotReplaceAKnownIdentity()
        {
            using MessagingUser alice = Certified("alice");
            using MessagingUser bob = Certified("bob");
            alice.Connect("alice", bob, "bob");
            using MessagingUser newPhone = Certified("alice");
            newPhone.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = newPhone.Messaging.SendMessage("bob", "It is me").Ok();
            bob.Messaging.ReceiveSealed(message).Fails(CryptoErrorCode.IdentityChanged);
            bob.Messaging.AcceptNewIdentity("alice", newPhone.Messaging.GetSafetyNumber("bob").Ok()).Ok();
            Assert.Equal("alice", bob.Messaging.ReceiveSealed(message).Ok().PeerId);
        }

        [Fact]
        public void KnownName_GoesBeforeTheCertifiedOne()
        {
            using MessagingUser alice = Certified("alice.smith");
            using MessagingUser bob = Certified("bob");
            alice.Connect("my friend", bob, "bob");
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            Assert.Equal(new SealedSender("my friend", "alice.smith"), bob.Messaging.IdentifySender(message).Ok());
            Assert.Equal("my friend", bob.Messaging.ReceiveSealed(message).Ok().PeerId);
        }

        /// <summary>
        /// The recipient has all elliptic-curve keys, but gets another secret from the KEM. This is what an attacker with a quantum computer has.
        /// </summary>
        [Fact]
        public void Identity_IsAlsoHiddenFromQuantumComputers()
        {
            using MessagingUser alice = Certified("alice");
            TestStorage storage = new();
            using MessagingUser bob = new(storage: storage);
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            bob.Messaging.IdentifySender(message).Ok();
            using SecureMessaging attacker = new(new SecureMessagingOptions
            {
                CryptoProvider = new WrongKem(),
                SessionStorage = storage.Copy(),
                StorageKey = MessagingUser.StorageKey,
                Clock = () => new TestClock().Now,
            });
            attacker.IdentifySender(message).Fails(CryptoErrorCode.AuthenticationFailed);
        }

        [Fact]
        public void SenderIsFound_AmongManyPeers()
        {
            using MessagingUser bob = Certified("bob");
            MessagingUser[] peers = [.. Enumerable.Range(0, 12).Select(i => Certified($"peer {i}"))];
            foreach (MessagingUser peer in peers)
            {
                peer.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
                bob.Messaging.ReceiveSealed(peer.Messaging.SendMessage("bob", "x").Ok()).Ok();
            }

            for (int i = peers.Length - 1; i >= 0; i--)
            {
                peers[i].Messaging.ReceiveSealed(bob.Messaging.SendMessage($"peer {i}", "x").Ok()).Ok();
                byte[] message = peers[i].Messaging.SendMessage("bob", "y").Ok();
                Assert.Equal($"peer {i}", bob.Messaging.ReceiveSealed(message).Ok().PeerId);
                message[^1] ^= 1;
                Assert.True(bob.Messaging.ReceiveSealed(message).IsFailure);
                peers[i].Dispose();
            }
        }

        [Fact]
        public void SealedMessage_CanBeStoredBeforeItsKeyIsDeleted()
        {
            using MessagingUser alice = Certified("alice");
            using MessagingUser bob = Certified("bob");
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] message = alice.Messaging.SendMessage("bob", "x").Ok();
            Assert.True(bob.Messaging.ReceiveSealed(message, (Action<SealedMessage>)(_ => throw new IOException("full"))).IsFailure);
            List<SealedMessage> stored = [];
            bob.Messaging.ReceiveSealed(message, stored.Add).Ok();
            Assert.Equal("alice", Assert.Single(stored).PeerId);
        }

        private static MessagingUser Certified(string name)
        {
            MessagingUser user = new(configure: options => options.SenderCertificateKeys = [ServerKey.PublicKey]);
            user.Messaging.SenderCertificate = SenderCertificate.FromBytes(Issue(user, name, ServerKey).ToBytes()).Ok();
            return user;
        }

        private static SenderCertificate Issue(MessagingUser user, string name, AsymmetricKeyPair server)
        {
            return Issuer.Issue(name, user.Messaging.CreatePreKeyPublication(0).Ok(), user.Messaging.ClaimName(name).Ok(), server.PrivateKey, TimeSpan.FromDays(1)).Ok();
        }

        private static string? CertifiedName(MessagingUser sender, SenderCertificate certificate, TestClock clock)
        {
            using MessagingUser recipient = new(clock: clock, configure: options => options.SenderCertificateKeys = [ServerKey.PublicKey]);
            sender.Messaging.SenderCertificate = certificate;
            sender.Messaging.ForgetPeer("recipient");
            sender.Messaging.InitializeSession("recipient", recipient.Messaging.CreatePreKeyBundle().Ok()).Ok();
            return recipient.Messaging.IdentifySender(sender.Messaging.SendMessage("recipient", "x").Ok()).Ok().CertifiedName;
        }

        private static GroupSession Group(string name, string other)
        {
            GroupSession session = new("book club", name, new GroupSessionOptions { CryptoProvider = TestSetup.DefaultProvider });
            session.Initialize().Ok();
            session.AddParticipant(other).Ok();
            return session;
        }

        private static void AssertHides(byte[] message, byte[][] secrets)
        {
            // A shorter sequence could be in the encrypted data by chance.
            Assert.All(secrets, secret => Assert.True(secret.Length >= 8));
            Assert.All(secrets, secret => Assert.Equal(-1, message.AsSpan().IndexOf(secret)));
        }

        /// <summary>No two messages have eight bytes in common, except for the version, the suite and the type.</summary>
        private static void AssertUnlinkable(byte[][] messages)
        {
            HashSet<string> seen = [];
            foreach (byte[] message in messages)
            {
                string[] parts = [.. Enumerable.Range(4, message.Length - 12).Select(i => Convert.ToHexString(message, i, 8)).Distinct()];
                Assert.All(parts, part => Assert.DoesNotContain(part, seen));
                seen.UnionWith(parts);
            }

            Assert.Single(messages.Select(message => message.Length).Distinct());
        }

        /// <summary>Decapsulation gives a wrong secret. Everything else works.</summary>
        private sealed class WrongKem : ICryptoProvider
        {
            public string Name => "wrong KEM";

            public IAesCbc? GetAesCbc()
            {
                return TestSetup.DefaultProvider.GetAesCbc();
            }

            public IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm)
            {
                return TestSetup.DefaultProvider.GetKeyAgreement(algorithm);
            }

            public IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm)
            {
                return new Kem(TestSetup.DefaultProvider.GetKeyEncapsulation(algorithm)!);
            }

            public ISignatureScheme? GetSignature(SignatureAlgorithm algorithm)
            {
                return TestSetup.DefaultProvider.GetSignature(algorithm);
            }

            private sealed class Kem(IKeyEncapsulation inner) : IKeyEncapsulation
            {
                public int EncapsulationKeySize => inner.EncapsulationKeySize;

                public int CiphertextSize => inner.CiphertextSize;

                public AsymmetricKeyPair GenerateKeyPair()
                {
                    return inner.GenerateKeyPair();
                }

                public void Encapsulate(byte[] encapsulationKey, out byte[] ciphertext, out byte[] sharedSecret)
                {
                    inner.Encapsulate(encapsulationKey, out ciphertext, out sharedSecret);
                }

                public byte[] Decapsulate(byte[] privateKey, byte[] ciphertext)
                {
                    return new byte[32];
                }
            }
        }
    }
}
