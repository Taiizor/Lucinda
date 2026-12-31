// <copyright file="CompromiseTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.Ratchet;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Plays an attacker who gets a complete copy of the state of a user at some point.
    /// </summary>
    public class CompromiseTests
    {
        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void ForwardSecrecy_StolenStateCannotReadEarlierMessages(CipherSuite suite, string provider)
        {
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            List<byte[]> toBob = [];
            List<byte[]> toAlice = [];
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            for (int i = 0; i < 5; i++)
            {
                toBob.Add(alice.Messaging.SendMessage("bob", "secret").Ok());
                bob.Messaging.ReceiveMessage("alice", toBob[^1]).Ok();
                toAlice.Add(bob.Messaging.SendMessage("alice", "secret").Ok());
                alice.Messaging.ReceiveMessage("bob", toAlice[^1]).Ok();
            }

            using SecureMessaging stolenBob = bob.Steal();
            using SecureMessaging stolenAlice = alice.Steal();
            Assert.All(toBob, message => Assert.True(stolenBob.ReceiveMessage("alice", message).IsFailure));
            Assert.All(toAlice, message => Assert.True(stolenAlice.ReceiveMessage("bob", message).IsFailure));

            // The handshake cannot be repeated either, because the one-time pre-key is gone.
            stolenBob.ForgetPeer("alice").Ok();
            stolenBob.ReceiveMessage("alice", toBob[0]).Fails(CryptoErrorCode.PreKeyUnavailable);
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void PostCompromiseSecurity_StolenStateBecomesUseless(CipherSuite suite, string provider)
        {
            using MessagingUser alice = new(suite, provider);
            using MessagingUser bob = new(suite, provider);
            alice.Connect("alice", bob, "bob");

            using SecureMessaging stolen = bob.Steal();
            byte[] next = alice.Messaging.SendMessage("bob", "readable").Ok();
            Assert.Equal("readable", stolen.ReceiveMessage("alice", next).Ok());
            bob.Messaging.ReceiveMessage("alice", next).Ok();

            // One round trip brings new keys that the attacker does not know.
            alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "answer").Ok()).Ok();
            byte[] healed = alice.Messaging.SendMessage("bob", "unreadable").Ok();
            Assert.True(stolen.ReceiveMessage("alice", healed).IsFailure);
            Assert.Equal("unreadable", bob.Messaging.ReceiveMessage("alice", healed).Ok());
        }

        /// <summary>
        /// The attacker breaks every elliptic-curve key, as a quantum computer could: the ephemeral keys of the elliptic ratchet
        /// are fixed. Only the post-quantum ratchet protects the session.
        /// </summary>
        [Fact]
        public void PostCompromiseSecurity_HoldsWithoutTheEllipticRatchet()
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            RoundTrips(alice, bob, 2);
            PostQuantumRatchet stolen = bob.Clone();
            uint epoch = bob.Epoch;
            RoundTrips(alice, bob, 4);
            Assert.True(bob.Epoch >= epoch + 2);

            (PostQuantumHeader header, byte[] key) = alice.NextSend(0);
            Assert.Equal(key, bob.Receive(header, Limits));
            Assert.Throws<ProtocolException>(() => stolen.Receive(header, Limits));
        }

        /// <summary>
        /// Two sessions start with the same secret, as if an attacker knew it. Their keys have to part after the first exchange,
        /// because only the fresh ML-KEM secret differs.
        /// </summary>
        [Fact]
        public void PostQuantumKeys_DependOnTheEncapsulatedSecret()
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            (PostQuantumRatchet otherAlice, PostQuantumRatchet otherBob) = CreatePair();
            Assert.Equal(alice.Clone().NextSend(0).MessageKey, otherAlice.Clone().NextSend(0).MessageKey);
            RoundTrips(alice, bob, 3);
            RoundTrips(otherAlice, otherBob, 3);
            Assert.True(alice.Epoch > 0);
            Assert.Equal(alice.Epoch, otherAlice.Epoch);
            Assert.NotEqual(alice.NextSend(0).MessageKey, otherAlice.NextSend(0).MessageKey);
        }

        /// <summary>A message can only be read with the secrets of both ratchets and the same handshake.</summary>
        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public void MessageKeys_NeedBothRatchetsAndTheTranscript(int changed)
        {
            SuiteContext suite = SuiteContext.Create(CipherSuite.P384MLKem1024, BouncyCastleCryptoProvider.Instance);
            using AsymmetricKeyPair preKey = suite.Agreement.GenerateKeyPair();
            byte[][] secrets = [.. Enumerable.Range(0, 5).Select(i => Enumerable.Repeat((byte)i, i == 4 ? 64 : 32).ToArray())];
            HandshakeSecrets original = new(secrets[0], secrets[1], secrets[2], secrets[3], secrets[4]);
            HandshakeSecrets different = changed switch
            {
                1 => original with { ClassicalRootKey = new byte[32].Select(_ => (byte)9).ToArray() },
                2 => original with { PostQuantumRootKey = new byte[32] },
                3 => original with { AssociatedData = new byte[64] },
                _ => original,
            };
            PreKeyRecord record = new(new PublicPreKey(1, preKey.PublicKey, null, []), preKey.PrivateKey, null, 0);

            // The secrets are wiped when they are used, so each side needs its own copy.
            TripleRatchet bob = TripleRatchet.CreateResponder(suite, Copy(different), record);
            TripleRatchet alice = TripleRatchet.CreateInitiator(suite, Copy(original), preKey.PublicKey);
            byte[] message = alice.Encrypt([1, 2, 3], Limits);
            if (changed == 0)
            {
                Assert.Equal([1, 2, 3], bob.Decrypt(message, Limits));
            }
            else
            {
                ProtocolException exception = Assert.Throws<ProtocolException>(() => bob.Decrypt(message, Limits));
                Assert.Equal(CryptoErrorCode.AuthenticationFailed, exception.Code);
            }
        }

        [Fact]
        public void PostQuantumKeys_DifferInEveryMessage()
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            HashSet<string> keys = [];
            for (int i = 0; i < 30; i++)
            {
                (PostQuantumHeader header, byte[] key) = alice.NextSend(0);
                Assert.Equal(key, bob.Receive(header, Limits));
                Assert.True(keys.Add(Convert.ToHexString(key)));
                (header, key) = bob.NextSend(0);
                Assert.Equal(key, alice.Receive(header, Limits));
                Assert.True(keys.Add(Convert.ToHexString(key)));
            }

            Assert.Equal(alice.Epoch, bob.Epoch);
            Assert.True(alice.Epoch >= 14, $"Only {alice.Epoch} exchanges in 30 round trips.");
        }

        /// <summary>One side sends for a long time without an answer. The exchange waits and then continues.</summary>
        [Fact]
        public void PostQuantumExchange_SurvivesLossAndSilence()
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            Random random = new(7);
            for (int round = 0; round < 60; round++)
            {
                (PostQuantumRatchet sender, PostQuantumRatchet receiver) = random.Next(2) == 0 ? (alice, bob) : (bob, alice);
                for (int i = random.Next(8); i >= 0; i--)
                {
                    (PostQuantumHeader header, byte[] key) = sender.NextSend(0);
                    if (random.Next(3) == 0)
                    {
                        Assert.Equal(key, receiver.Receive(header, Limits));
                    }
                }
            }

            Assert.True(alice.Epoch > 3);
            Assert.InRange((int)alice.Epoch - (int)bob.Epoch, -1, 1);
        }

        private static HandshakeSecrets Copy(HandshakeSecrets secrets)
        {
            return new HandshakeSecrets(
                [.. secrets.ClassicalRootKey],
                [.. secrets.PostQuantumRootKey],
                [.. secrets.InitiatorHeaderKey],
                [.. secrets.ResponderNextHeaderKey],
                secrets.AssociatedData);
        }

        private static RatchetLimits Limits => new(1000, 1000, 1000, 0, 0);

        private static (PostQuantumRatchet Alice, PostQuantumRatchet Bob) CreatePair()
        {
            SuiteContext suite = SuiteContext.Create(CipherSuite.P384MLKem1024, BouncyCastleCryptoProvider.Instance);
            byte[] shared = new byte[32];
            return (PostQuantumRatchet.Create(suite, true, shared), PostQuantumRatchet.Create(suite, false, shared));
        }

        private static void RoundTrips(PostQuantumRatchet alice, PostQuantumRatchet bob, int count)
        {
            for (int i = 0; i < count; i++)
            {
                bob.Receive(alice.NextSend(0).Header, Limits);
                alice.Receive(bob.NextSend(0).Header, Limits);
            }
        }
    }
}
