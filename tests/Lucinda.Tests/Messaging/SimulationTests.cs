// <copyright file="SimulationTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Random conversations over a network that loses, repeats, reorders and changes messages, with users who restart
    /// their application and start new sessions at any time, and with a storage that fails now and then.
    /// </summary>
    public class SimulationTests
    {
        public static TheoryData<int, CipherSuite> Seeds()
        {
            TheoryData<int, CipherSuite> data = [];
            for (int seed = 1; seed <= 6; seed++)
            {
                data.Add(seed, seed % 3 == 0 ? CipherSuite.X25519MLKem768 : CipherSuite.P384MLKem1024);
            }

            data.Add(7, CipherSuite.ClassicalP384);
            return data;
        }

        [Theory]
        [MemberData(nameof(Seeds))]
        public void Conversation_NeverLosesAnAuthenticMessage(int seed, CipherSuite suite)
        {
            const int Steps = 1500;
            Random random = new(seed);
            string? provider = suite == CipherSuite.X25519MLKem768 ? TestSetup.Managed : null;
            using MessagingUser alice = new(suite, provider, configure: Configure);
            using MessagingUser bob = new(suite, provider, configure: Configure);
            (MessagingUser User, string Name)[] users = [(alice, "alice"), (bob, "bob")];
            List<Packet>[] network = [[], []];
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            int delivered = 0;
            int number = 0;

            for (int step = 0; step < Steps; step++)
            {
                int self = random.Next(2);
                (MessagingUser user, string name) = users[self];
                (MessagingUser peer, string peerName) = users[1 - self];
                List<Packet> inbox = network[self];

                switch (random.Next(100))
                {
                    case < 45 when user.Messaging.HasSession(peerName):
                        if (random.Next(20) == 0)
                        {
                            user.Storage.WritesUntilFailure = 0;
                            user.Messaging.SendMessage(peerName, "never sent").Fails(CryptoErrorCode.StorageFailed);
                        }

                        string text = $"{name} {number++}";
                        byte[] data = user.Messaging.SendMessage(peerName, text).Ok();
                        network[1 - self].Add(new Packet(text, data));
                        break;
                    case < 85 when inbox.Count > 0:
                        // Mostly in order, sometimes any message.
                        Packet packet = inbox[random.Next(4) == 0 ? random.Next(inbox.Count) : 0];
                        if (random.Next(10) == 0)
                        {
                            byte[] forged = [.. packet.Data];
                            forged[random.Next(forged.Length)] ^= (byte)(1 << random.Next(8));
                            Assert.True(user.Messaging.ReceiveMessage(peerName, forged).IsFailure, "A changed message was accepted.");
                        }

                        if (random.Next(10) == 0 && !packet.WasDelivered)
                        {
                            // A first message needs several writes. The failure can hit any of them, or none.
                            user.Storage.WritesUntilFailure = random.Next(4);
                            CryptoResult<string> interrupted = user.Messaging.ReceiveMessage(peerName, packet.Data);
                            user.Storage.WritesUntilFailure = int.MaxValue;
                            if (interrupted.IsSuccess)
                            {
                                Assert.Equal(packet.Text, interrupted.Value);
                                packet.WasDelivered = true;
                                delivered++;
                            }
                            else
                            {
                                interrupted.Fails(CryptoErrorCode.StorageFailed);
                            }
                        }

                        CryptoResult<string> received = user.Messaging.ReceiveMessage(peerName, packet.Data);
                        if (packet.WasDelivered)
                        {
                            Assert.True(received.IsFailure, "A message was accepted twice.");
                        }
                        else
                        {
                            Assert.Equal(packet.Text, received.Ok());
                            delivered++;
                            packet.WasDelivered = true;
                        }

                        // One in ten messages stays in the network and arrives again.
                        if (random.Next(10) != 0)
                        {
                            inbox.Remove(packet);
                        }

                        break;
                    case < 90 when inbox.Count > 0:
                        inbox.RemoveAt(random.Next(inbox.Count));
                        break;
                    case < 95:
                        user.Restart();
                        break;
                    case 95:
                        user.Messaging.InitializeSession(peerName, peer.Messaging.CreatePreKeyBundle().Ok()).Ok();
                        break;
                    default:
                        break;
                }
            }

            Assert.True(delivered > Steps / 5, $"Only {delivered} messages were delivered.");

            // Both sides must be able to talk after the chaos.
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("end", bob.Messaging.ReceiveMessage("alice", alice.Messaging.SendMessage("bob", "end").Ok()).Ok());
                Assert.Equal("end", alice.Messaging.ReceiveMessage("bob", bob.Messaging.SendMessage("alice", "end").Ok()).Ok());
            }

            Assert.Equal(alice.Messaging.GetSafetyNumber("bob").Ok(), bob.Messaging.GetSafetyNumber("alice").Ok());

            // Sessions are started more often than in reality, so more of them have to be kept.
            static void Configure(SecureMessagingOptions options)
            {
                options.MaxArchivedSessions = 100;
            }
        }

        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        public void Group_NeverLosesAnAuthenticMessage(int seed)
        {
            const int Steps = 500;
            Random random = new(seed);
            byte[] storageKey = MessagingUser.StorageKey;
            string[] names = ["alice", "bob", "carol", "dave"];
            GroupSessionOptions options = new() { CryptoProvider = TestSetup.DefaultProvider, MaxMessagesPerKey = 40 };
            GroupSession[] members = [.. names.Select(name => new GroupSession("group", name, options))];
            List<Packet>[] network = [[], [], [], []];
            void Distribute(int sender)
            {
                byte[] key = members[sender].CreateDistributionMessage().Ok();
                for (int other = 0; other < members.Length; other++)
                {
                    if (other != sender)
                    {
                        members[other].ProcessDistributionMessage(names[sender], key).Ok();
                    }
                }
            }

            for (int i = 0; i < members.Length; i++)
            {
                members[i].Initialize().Ok();
                foreach (string name in names.Where(name => name != names[i]))
                {
                    members[i].AddParticipant(name).Ok();
                }
            }

            for (int i = 0; i < members.Length; i++)
            {
                Distribute(i);
            }

            int delivered = 0;
            for (int step = 0; step < Steps; step++)
            {
                int self = random.Next(members.Length);
                List<Packet> inbox = network[self];
                switch (random.Next(100))
                {
                    case < 25:
                        if (members[self].IsRekeyRequired)
                        {
                            members[self].ReKey().Ok();
                            Distribute(self);
                        }

                        string text = $"{names[self]}:{step}";
                        byte[] data = members[self].Encrypt(System.Text.Encoding.UTF8.GetBytes(text)).Ok();
                        for (int other = 0; other < members.Length; other++)
                        {
                            if (other != self && random.Next(10) != 0)
                            {
                                network[other].Add(new Packet(text, data));
                            }
                        }

                        break;
                    case < 90 when inbox.Count > 0:
                        Packet packet = inbox[random.Next(3) == 0 ? random.Next(Math.Min(inbox.Count, 10)) : 0];
                        if (random.Next(5) == 0)
                        {
                            byte[] forged = [.. packet.Data];
                            forged[random.Next(forged.Length)] ^= (byte)(1 << random.Next(8));
                            Assert.True(members[self].Decrypt(forged).IsFailure, "A changed message was accepted.");
                        }

                        ReceivedGroupMessage received = members[self].Decrypt(packet.Data).Ok();
                        Assert.Equal(packet.Text, System.Text.Encoding.UTF8.GetString(received.Data));
                        Assert.StartsWith(received.SenderId + ":", packet.Text);
                        members[self].Decrypt(packet.Data).Fails(CryptoErrorCode.DuplicateMessage);
                        inbox.Remove(packet);
                        delivered++;
                        break;
                    case < 95:
                        byte[] state = members[self].ExportState(storageKey).Ok();
                        members[self].Dispose();
                        members[self] = GroupSession.ImportState(state, storageKey, options).Ok();
                        break;
                    default:
                        break;
                }
            }

            Assert.True(delivered > Steps / 4, $"Only {delivered} messages were delivered.");
        }

        private sealed class Packet(string text, byte[] data)
        {
            public string Text { get; } = text;

            public byte[] Data { get; } = data;

            public bool WasDelivered { get; set; }
        }
    }
}
