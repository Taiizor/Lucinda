// <copyright file="ManagerSimulationTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Several devices of each user have the key of the account. They change the device list without knowing of each other, their clocks are wrong, their disks are full from time to time, and the
    /// server only keeps the newest list. In the end, everybody has to agree on the devices, and nobody may have lost a message.
    /// </summary>
    public class ManagerSimulationTests
    {
        [Theory]
        [InlineData(1, false, true)]
        [InlineData(2, true, false)]
        [InlineData(3, true, true)]
        public void Everybody_AgreesInTheEnd(int seed, bool fullDisks, bool wrongClocks)
        {
            new Simulation(seed, fullDisks, wrongClocks).Run();
        }

        private sealed class Simulation(int seed, bool fullDisks, bool wrongClocks)
        {
            private static readonly string[] Names = ["alice", "bob"];
            private readonly Random _random = new(seed);
            private readonly TestClock _time = new();
            private readonly Dictionary<string, List<Device>> _users = Names.ToDictionary(name => name, _ => new List<Device>());
            private readonly Dictionary<string, DeviceList> _server = [];
            private readonly List<Packet> _network = [];
            private int _received;

            public void Run()
            {
                foreach (string user in Names)
                {
                    Device first = Create(user, null);
                    first.Messaging.CreateAccount().Ok();
                    Upload(first);
                }

                for (int step = 0; step < 200; step++)
                {
                    _time.Advance(TimeSpan.FromSeconds(_random.Next(5)));
                    Device[] candidates = [.. _users[Names[_random.Next(2)]].Where(device => !device.IsLost && device.Messaging.HasAccount)];
                    if (candidates.Length > 0)
                    {
                        Act(candidates[_random.Next(candidates.Length)], $"message {step}");
                    }
                }

                // Everybody asks the server and writes several times, and gets the messages that have waited. The answers also bring lists that the server has never had.
                Device[] devices = [.. _users.Values.SelectMany(list => list).Where(device => !device.IsLost)];
                for (int round = 0; round < 4; round++)
                {
                    _time.Advance(TimeSpan.FromSeconds(1));
                    Array.ForEach(devices, Synchronize);
                    foreach (Device device in devices.Where(device => device.Messaging.HasAccount))
                    {
                        Send(device, "nearly the end");
                    }

                    DeliverAll();
                }

                Array.ForEach(devices, Synchronize);
                Array.ForEach(devices, Synchronize);

                devices = [.. devices.Where(device => !IsForgotten(device))];
                foreach (Device device in devices)
                {
                    string state = $"{device} is not among {Show(_server[device.User], device.User)}";
                    Assert.True(device.Messaging.HasAccount, state);
                    state = $"{device} has {Show(device.Messaging.GetDeviceList().Ok(), device.User)}, the server has {Show(_server[device.User], device.User)}";
                    Assert.True(device.Messaging.GetDeviceList().Ok().Id.SequenceEqual(_server[device.User].Id), state);

                    // When the device that has signed the removal is lost as well, before another one has got its list, the user has to remove both.
                    Assert.All(_users[device.User].Where(other => other.RemovedBy != null && IsReliable(other.RemovedBy)), other => Assert.DoesNotContain(other.ToString(), state));
                    Assert.All(devices.Where(other => other.User == device.User), other => Assert.Contains(other.ToString(), state));
                }

                DeliverAll();
                Assert.DoesNotContain(_network, packet => devices.Contains(packet.From) && devices.Contains(packet.To));
                _network.Clear();
                foreach (Device device in devices)
                {
                    Send(device, "the end");
                    Assert.Equal(
                        devices.Where(other => other != device).Select(other => other.ToString()).OrderBy(item => item),
                        _network.Where(packet => !packet.To.IsLost).Select(packet => packet.To.ToString()).OrderBy(item => item));
                    DeliverAll();
                    Assert.DoesNotContain(_network, packet => !packet.To.IsLost);
                    _network.Clear();
                }

                Assert.True(_received > 40, $"Only {_received} messages were received.");
            }

            private static string Other(string user)
            {
                return user == Names[0] ? Names[1] : Names[0];
            }

            /// <summary>The device that has added it was lost before another one with the key of the account got to know the list. The user has to link it again.</summary>
            private bool IsForgotten(Device device)
            {
                return device.AddedBy != null && !IsReliable(device.AddedBy) && !_server[device.User].Devices.Contains(device.Messaging.DeviceId);
            }

            private bool IsReliable(Device device)
            {
                return !device.IsLost && !IsForgotten(device);
            }

            private void Act(Device device, string text)
            {
                switch (_random.Next(100))
                {
                    case < 35:
                        if (_random.Next(3) == 0 || !device.Messaging.ListContacts().Contains(Other(device.User)))
                        {
                            Synchronize(device);
                        }

                        if (device.Messaging.HasAccount)
                        {
                            Send(device, text);
                        }

                        break;

                    case < 75 when _network.Count > 0:
                        Packet packet = _network[_random.Next(_network.Count)];
                        if (packet.To.IsLost || packet.From.IsLost || Receive(packet))
                        {
                            _network.Remove(packet);
                        }

                        break;

                    case < 80:
                        device.Open();
                        break;

                    case < 89 when device.Messaging.CanManageDevices && _users[device.User].Count(other => !other.IsLost) < 6:
                        Device added = Create(device.User, device);
                        bool isManager = _random.Next(3) > 0;
                        do
                        {
                            // The secret of the request is only in memory, so a restart makes a new one necessary.
                            byte[] request = added.Messaging.CreateLinkRequest().Ok();
                            byte[] response = Retry(device, () => device.Messaging.AddDevice(request, isManager)).Ok();
                            Retry(added, () => added.Messaging.CompleteLink(response));
                        }
                        while (!added.Messaging.HasAccount);

                        Upload(device);
                        break;

                    case < 95 when device.Messaging.CanManageDevices:
                        uint[] others = [.. device.Messaging.GetDeviceList().Ok().Devices.Where(id => id != device.Messaging.DeviceId)];
                        Device? lost = others.Length < 2 ? null : Find(device.User, others[_random.Next(others.Length)]);
                        if (lost != null)
                        {
                            lost.RemovedBy = device;
                            Retry(device, () => device.Messaging.RemoveDevice(lost.Messaging.DeviceId)).Ok();
                            Upload(device);
                        }

                        break;
                }
            }

            private void Send(Device device, string text)
            {
                foreach (string? contact in new[] { Other(device.User), null })
                {
                    CryptoResult<IReadOnlyList<AccountDevice>> missing = device.Messaging.GetDevicesWithoutSession(contact);
                    if (missing.ErrorCode == CryptoErrorCode.NoSession)
                    {
                        // Another own device has written to the contact. Only its account is known.
                        device.Messaging.SetDevices(contact, _server[contact!]).Ok();
                        missing = device.Messaging.GetDevicesWithoutSession(contact);
                    }

                    foreach (AccountDevice target in missing.Ok())
                    {
                        // The server could delete the pre-keys of a device that it does not know any more. It has them all here.
                        PreKeyBundle bundle = Find(contact ?? device.User, target.DeviceId).Messaging.CreatePreKeyPublication(1).Ok().TakeBundle();
                        Retry(device, () => device.Messaging.InitializeSession(contact, target.DeviceId, bundle)).Ok();
                    }
                }

                AccountSendResult sent = Retry(device, () => device.Messaging.Send(Other(device.User), Encoding.UTF8.GetBytes(text))).Ok();
                Assert.Empty(sent.DevicesWithoutSession);
                foreach (DeviceMessage message in sent.Messages)
                {
                    _network.Add(new Packet(device, Find(message.Recipient.Contact ?? device.User, message.Recipient.DeviceId), message.Message, text));
                }
            }

            /// <returns><c>false</c> when the recipient does not accept the sender yet. Then the message has to be received later.</returns>
            private bool Receive(Packet packet)
            {
                // A disk that is full for a while can leave a message behind that counts as received. The application has it then, because it was stored before.
                AccountMessage? stored = null;
                CryptoResult<bool> Receive() => packet.To.Messaging.Receive(packet.Message, (AccountMessage message) => stored = message);
                CryptoResult<bool> result = Retry(packet.To, Receive, canFailTooLate: false);
                if (result.ErrorCode == CryptoErrorCode.UnknownSender)
                {
                    packet.To.Messaging.SetDevices(packet.From.User, packet.To.Messaging.IdentifySender(packet.Message).Ok().Devices!).Ok();
                    result = Receive();
                }

                if (result.ErrorCode == CryptoErrorCode.UnknownDevice)
                {
                    Synchronize(packet.To);
                    result = Receive();
                }

                if (result.ErrorCode == CryptoErrorCode.UnknownDevice)
                {
                    return false;
                }

                Assert.True(stored != null && (result.IsSuccess || result.ErrorCode == CryptoErrorCode.DuplicateMessage), $"{packet.From} to {packet.To}: {result.ErrorCode}, stored: {stored != null}");
                Assert.Equal(packet.Text, Encoding.UTF8.GetString(stored!.Data));
                Assert.Equal(new AccountDevice(packet.From.User == packet.To.User ? null : packet.From.User, packet.From.Messaging.DeviceId), stored.Sender);
                if (stored.OwnDevicesChanged)
                {
                    Upload(packet.To);
                }

                _received++;
                return true;
            }

            private void DeliverAll()
            {
                foreach (Packet packet in _network.Where(packet => !packet.From.IsLost && !packet.To.IsLost && packet.From.Messaging.HasAccount && packet.To.Messaging.HasAccount).ToArray())
                {
                    if (Receive(packet))
                    {
                        _network.Remove(packet);
                    }
                }

            }

            private void Synchronize(Device device)
            {
                Retry(device, () => device.Messaging.SetDevices(null, _server[device.User])).Ok();
                if (device.Messaging.HasAccount)
                {
                    Upload(device);
                    Retry(device, () => device.Messaging.SetDevices(Other(device.User), _server[Other(device.User)])).Ok();
                }
            }

            private void Upload(Device device)
            {
                DeviceList list = DeviceList.FromBytes(device.Messaging.GetDeviceList().Ok().ToBytes()).Ok();
                if (list.IsNewerThan(_server.GetValueOrDefault(device.User)))
                {
                    _server[device.User] = list;
                }
            }

            /// <summary>Runs an operation again when the disk was full, sometimes after a restart.</summary>
            /// <param name="canFailTooLate">
            /// Whether the disk may also report a failure although it has written the data. A first message can get lost then, because two records belong to it. This is not about the devices.
            /// </param>
            private CryptoResult<T> Retry<T>(Device device, Func<CryptoResult<T>> action, bool canFailTooLate = true)
            {
                if (fullDisks && _random.Next(5) == 0)
                {
                    device.Storage.StaysFull = true;
                    device.Storage.FailsTooLate = canFailTooLate && _random.Next(2) == 0;
                    device.Storage.WritesUntilFailure = _random.Next(8);
                    CryptoResult<T> result = action();
                    device.Storage.WritesUntilFailure = int.MaxValue;
                    device.Storage.StaysFull = false;
                    device.Storage.FailsTooLate = false;
                    if (result.ErrorCode != CryptoErrorCode.StorageFailed)
                    {
                        return result;
                    }

                    if (_random.Next(2) == 0)
                    {
                        device.Open();
                    }
                }

                return action();
            }

            private Device Create(string user, Device? addedBy)
            {
                Device device = new(user, _users[user].Count + 1, addedBy, _time, wrongClocks ? TimeSpan.FromMinutes(_random.Next(-120, 120)) : TimeSpan.Zero);
                _users[user].Add(device);
                return device;
            }

            private Device Find(string user, uint deviceId)
            {
                return _users[user].Single(device => device.Messaging.Messaging.LocalIdentity is { } identity && DeviceEntry.GetDeviceId(identity.Digest) == deviceId);
            }

            private string Show(DeviceList list, string user)
            {
                return $"[{string.Join(", ", list.Devices.Select(id => Find(user, id)))}]";
            }
        }

        private sealed class Device
        {
            private readonly string _name;
            private readonly Func<DateTimeOffset> _clock;

            public Device(string user, int number, Device? addedBy, TestClock time, TimeSpan difference)
            {
                User = user;
                AddedBy = addedBy;
                _name = $"{user} #{number}";
                _clock = () => time.Now + difference;
                Open();
            }

            public string User { get; }

            public Device? AddedBy { get; }

            public TestStorage Storage { get; } = new();

            public AccountMessaging Messaging { get; private set; } = null!;

            public Device? RemovedBy { get; set; }

            public bool IsLost => RemovedBy != null;

            public void Open()
            {
                Messaging?.Dispose();
                Messaging = new AccountMessaging(new SecureMessagingOptions
                {
                    Suite = CipherSuite.ClassicalP384,
                    CryptoProvider = TestSetup.DefaultProvider,
                    Clock = _clock,
                    SessionStorage = Storage,
                    StorageKey = MessagingUser.StorageKey,
                });
            }

            public override string ToString()
            {
                return IsLost ? _name + " (lost)" : _name;
            }
        }

        private sealed record Packet(Device From, Device To, byte[] Message, string Text);
    }
}
