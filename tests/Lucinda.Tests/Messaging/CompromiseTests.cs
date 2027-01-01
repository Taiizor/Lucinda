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
        [Theory]
        [InlineData(0)]
        [InlineData(7)]
        [InlineData(20)]
        [InlineData(29)]
        [InlineData(50)]
        public void PostCompromiseSecurity_HoldsWithoutTheEllipticRatchet(int roundTripsBefore)
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            RoundTrips(alice, bob, roundTripsBefore);
            PostQuantumRatchet stolen = bob.Clone();
            uint epoch = bob.Epoch;

            // The rest of the exchange that was under way, and a whole new one.
            while (alice.Epoch < epoch + 2 || bob.Epoch < epoch + 2)
            {
                (PostQuantumHeader next, _) = alice.NextSend();
                bob.Receive(next, Limits);
                alice.Receive(bob.NextSend().Header, Limits);
            }

            RoundTrips(alice, bob, 1);
            (PostQuantumHeader header, byte[] key) = alice.NextSend();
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
            Assert.Equal(alice.Clone().NextSend().MessageKey, otherAlice.Clone().NextSend().MessageKey);
            RoundTrips(alice, bob, 30);
            RoundTrips(otherAlice, otherBob, 30);
            Assert.True(alice.Epoch > 0);
            Assert.Equal(alice.Epoch, otherAlice.Epoch);
            Assert.NotEqual(alice.NextSend().MessageKey, otherAlice.NextSend().MessageKey);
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
            byte[] message = alice.Encrypt([1, 2, 3]);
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
            for (int i = 0; i < 100; i++)
            {
                (PostQuantumHeader header, byte[] key) = alice.NextSend();
                Assert.Equal(key, bob.Receive(header, Limits));
                Assert.True(keys.Add(Convert.ToHexString(key)));
                (header, key) = bob.NextSend();
                Assert.Equal(key, alice.Receive(header, Limits));
                Assert.True(keys.Add(Convert.ToHexString(key)));
            }

            // An exchange takes 28 round trips: 14 chunks of the key, and 14 of the ciphertext.
            Assert.InRange(alice.Epoch, 3u, 4u);
            Assert.InRange(bob.Epoch, 3u, 4u);
        }

        /// <summary>One side sends for a long time without an answer. The exchange waits and then continues.</summary>
        [Fact]
        public void PostQuantumExchange_SurvivesLossAndSilence()
        {
            (PostQuantumRatchet alice, PostQuantumRatchet bob) = CreatePair();
            Random random = new(7);
            for (int round = 0; round < 600; round++)
            {
                (PostQuantumRatchet sender, PostQuantumRatchet receiver) = random.Next(2) == 0 ? (alice, bob) : (bob, alice);
                for (int i = random.Next(8); i >= 0; i--)
                {
                    (PostQuantumHeader header, byte[] key) = sender.NextSend();
                    if (random.Next(3) == 0)
                    {
                        Assert.Equal(key, receiver.Receive(header, Limits));
                    }
                }
            }

            Assert.True(alice.Epoch > 5, $"Only {alice.Epoch} exchanges.");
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

        private static RatchetLimits Limits => new(1000, 1000, 1000, 0);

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
                bob.Receive(alice.NextSend().Header, Limits);
                alice.Receive(bob.NextSend().Header, Limits);
            }
        }
    }
}
