// <copyright file="AccountSimulationTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Two users add and remove devices, restart them, and write to each other over a network that loses, repeats and reorders messages.
    /// </summary>
    public class AccountSimulationTests
    {
        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        [InlineData(4)]
        public void Devices_ComeAndGoWithoutLosingMessages(int seed)
        {
            Random random = new(seed);
            Dictionary<string, List<Device>> users = new() { ["alice"] = [], ["bob"] = [] };
            Dictionary<string, DeviceList> server = [];
            List<Packet> network = [];
            int received = 0;
            int changes = 0;

            // The messages of a removed device may still be accepted by somebody who has not learned about the removal yet.
            HashSet<Device> removed = [];
            foreach (string name in users.Keys)
            {
                Device first = new();
                first.Messaging.CreateAccount().Ok();
                server[name] = first.Messaging.GetDeviceList().Ok();
                users[name].Add(first);
            }

            for (int step = 0; step < 500; step++)
            {
                string name = random.Next(2) == 0 ? "alice" : "bob";
                string peer = name == "alice" ? "bob" : "alice";
                Device device = users[name][random.Next(users[name].Count)];
                switch (random.Next(100))
                {
                    case < 40:
                        // Not every application asks the server before each message.
                        if (random.Next(3) == 0 || !device.Messaging.ListContacts().Contains(peer))
                        {
                            device.Messaging.SetDevices(peer, server[peer]).Ok();
                            device.Messaging.SetDevices(null, server[name]).Ok();
                        }

                        foreach (string? contact in new[] { peer, null })
                        {
                            CryptoResult<IReadOnlyList<AccountDevice>> missing = device.Messaging.GetDevicesWithoutSession(contact);
                            if (missing.ErrorCode == CryptoErrorCode.NoSession)
                            {
                                // Another own device has written to the contact. Only its account is known.
                                device.Messaging.SetDevices(peer, server[peer]).Ok();
                                missing = device.Messaging.GetDevicesWithoutSession(contact);
                            }

                            foreach (AccountDevice target in missing.Ok())
                            {
                                Device? owner = users[contact ?? name].Find(candidate => candidate.Messaging.DeviceId == target.DeviceId);
                                if (owner != null)
                                {
                                    device.Messaging.InitializeSession(contact, target.DeviceId, owner.Messaging.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
                                }
                            }
                        }

                        string text = $"message {step}";
                        CryptoResult<AccountSendResult> sent = device.Messaging.Send(peer, Encoding.UTF8.GetBytes(text));
                        foreach (DeviceMessage message in sent.IsSuccess ? sent.Value.Messages : [])
                        {
                            string recipientName = message.Recipient.Contact ?? name;
                            Device? addressee = users[recipientName].Find(candidate => candidate.Messaging.DeviceId == message.Recipient.DeviceId);
                            if (addressee != null)
                            {
                                network.Add(new Packet(device, addressee, message.Message, text, recipientName == name));
                            }
                        }

                        break;

                    case < 88 when network.Count > 0:
                        Packet packet = network[random.Next(network.Count)];
                        if (random.Next(8) != 0)
                        {
                            network.Remove(packet);
                        }

                        if (random.Next(15) == 0 || removed.Contains(packet.Target))
                        {
                            break;
                        }

                        AccountMessaging recipient = packet.Target.Messaging;
                        CryptoResult<AccountMessage> result = recipient.Receive(packet.Message);
                        if (result.ErrorCode == CryptoErrorCode.UnknownSender)
                        {
                            // The user accepts the unknown account.
                            recipient.SetDevices(users[name].Contains(packet.Target) ? peer : name, recipient.IdentifySender(packet.Message).Ok().Devices!).Ok();
                            result = recipient.Receive(packet.Message);
                        }

                        string outcome = $"Step {step}, {(result.IsSuccess ? "success" : result.Error)}";
                        if (packet.WasReceived)
                        {
                            Assert.True(result.IsFailure);
                        }
                        else if (removed.Contains(packet.Sender))
                        {
                            Assert.True(
                                result.IsSuccess || result.ErrorCode is CryptoErrorCode.UnknownDevice or CryptoErrorCode.NoSession or CryptoErrorCode.PreKeyUnavailable,
                                outcome);
                        }
                        else
                        {
                            Assert.True(result.IsSuccess, outcome);
                            Assert.Equal(packet.Text, Encoding.UTF8.GetString(result.Value.Data));
                            Assert.Equal(packet.IsCopy, result.Value.Sender.Contact == null);
                            Assert.Equal(packet.Sender.Messaging.DeviceId, result.Value.Sender.DeviceId);
                            received++;
                        }

                        packet.WasReceived = true;
                        break;

                    case < 94:
                        device.Restart();
                        break;

                    case < 97 when users[name].Count < 4:
                        Device added = new();
                        added.Messaging.CompleteLink(users[name][0].Messaging.AddDevice(added.Messaging.CreateLinkRequest().Ok()).Ok()).Ok();
                        server[name] = users[name][0].Messaging.GetDeviceList().Ok();
                        users[name].Add(added);
                        changes++;
                        break;

                    case >= 97 when users[name].Count > 1:
                        Device gone = users[name][^1];
                        users[name][0].Messaging.RemoveDevice(gone.Messaging.DeviceId).Ok();
                        server[name] = users[name][0].Messaging.GetDeviceList().Ok();
                        users[name].Remove(gone);
                        removed.Add(gone);
                        changes++;
                        break;
                }
            }

            Assert.True(received > 100, $"Only {received} messages were received.");
            Assert.True(changes > 5, $"The devices changed only {changes} times.");
        }

        private sealed class Device
        {
            private readonly TestStorage _storage = new();

            public Device()
            {
                Messaging = Open();
            }

            public AccountMessaging Messaging { get; private set; }

            public void Restart()
            {
                Messaging.Dispose();
                Messaging = Open();
            }

            private AccountMessaging Open()
            {
                // Accounts introduce themselves here, as if every user had met the other one.
                return new AccountMessaging(new SecureMessagingOptions
                {
                    CryptoProvider = TestSetup.DefaultProvider,
                    SessionStorage = _storage,
                    StorageKey = MessagingUser.StorageKey,
                });
            }
        }

        private sealed record Packet(Device Sender, Device Target, byte[] Message, string Text, bool IsCopy)
        {
            public bool WasReceived { get; set; }
        }
    }
}
