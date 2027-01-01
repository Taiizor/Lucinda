// <copyright file="AccountNetwork.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>The server: it has the lists and pre-keys of all accounts, and a mailbox for each device.</summary>
    internal sealed class AccountNetwork(CipherSuite suite = CipherSuite.P384MLKem1024, string? provider = null) : IDisposable
    {
        private readonly ICryptoProvider _provider = provider == null ? TestSetup.DefaultProvider : TestSetup.Provider(provider);
        private readonly Dictionary<string, DeviceList> _lists = [];
        private readonly Dictionary<string, NameClaim> _claims = [];
        private readonly Dictionary<(string, uint), AccountMessaging> _devices = [];
        private readonly Dictionary<(string, uint), Queue<byte[]>> _mailboxes = [];
        private readonly Dictionary<string, List<uint>> _numbers = [];
        private SenderCertificateIssuer? _issuer;
        private AsymmetricKeyPair? _key;

        private SenderCertificateIssuer Issuer => _issuer ??= new SenderCertificateIssuer(suite, _provider);

        private AsymmetricKeyPair Key => _key ??= Issuer.GenerateKeyPair().Ok();

        public AccountMessaging CreateDevice(TestStorage? storage = null)
        {
            return new AccountMessaging(new SecureMessagingOptions
            {
                Suite = suite,
                CryptoProvider = _provider,
                SessionStorage = storage,
                StorageKey = storage == null ? null : MessagingUser.StorageKey,
                SenderCertificateKeys = [Key.PublicKey],
            });
        }

        public AccountMessaging CreateAccount(string name, TestStorage? storage = null)
        {
            AccountMessaging device = CreateDevice(storage);
            device.CreateAccount().Ok();
            Upload(name, device);
            return device;
        }

        public AccountMessaging LinkDevice(string name, AccountMessaging manager, bool canManageDevices = false)
        {
            AccountMessaging device = CreateDevice();
            device.CompleteLink(manager.AddDevice(device.CreateLinkRequest().Ok(), canManageDevices).Ok()).Ok();
            Upload(name, manager);
            Upload(name, device);
            return device;
        }

        public void Upload(string name, AccountMessaging device)
        {
            _lists[name] = DeviceList.FromBytes(device.GetDeviceList().Ok().ToBytes()).Ok();
            Replace(name, device.DeviceId, device);
            _mailboxes.TryAdd((name, device.DeviceId), []);
            if (device.CanManageDevices)
            {
                _claims[name] = NameClaim.FromBytes(device.ClaimName(name).Ok().ToBytes()).Ok();
            }

            device.SenderCertificate = Issuer.Issue(name, _lists[name], _claims[name], Key.PrivateKey, TimeSpan.FromDays(1)).Ok();
        }

        /// <summary>Creates a certificate without any check, as a malicious server can.</summary>
        public SenderCertificate Certify(string name, AccountMessaging device)
        {
            return Issuer.Issue(name, device.GetDeviceList().Ok(), device.ClaimName(name).Ok(), Key.PrivateKey, TimeSpan.FromDays(1)).Ok();
        }

        /// <summary>Signs a list with one more device, which the manager itself would not add.</summary>
        public static DeviceList SignWith(AccountMessaging manager, byte[] identity, long? version = null)
        {
            using AsymmetricKeyPair key = manager.GetAccountKey();
            DeviceList list = manager.GetDeviceList().Ok();
            DeviceEntry added = new(identity);
            byte[][] removed = [.. list.Removed.Where(id => !id.SequenceEqual(DeviceEntry.GetRemovedId(identity)))];
            return DeviceList.FromBytes(DeviceList.Sign(
                manager.Messaging.Suite, key, version ?? DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeMilliseconds(), list.Start, [.. list.Entries, added], removed).ToBytes()).Ok();
        }

        /// <summary>Returns the number of a device. The first device that a user has uploaded is 1, the second one is 2, and so on.</summary>
        public uint Id(string name, int index)
        {
            return _numbers[name][index - 1];
        }

        public AccountDevice Device(string name, int index)
        {
            return new AccountDevice(name, Id(name, index));
        }

        public void Replace(string name, uint deviceId, AccountMessaging device)
        {
            if (!_numbers.TryGetValue(name, out List<uint>? numbers))
            {
                _numbers.Add(name, numbers = []);
            }

            if (!numbers.Contains(deviceId))
            {
                numbers.Add(deviceId);
            }

            _devices[(name, deviceId)] = device;
        }

        public AccountMessaging DeviceOf(string name, int index)
        {
            return _devices[(name, Id(name, index))];
        }

        public NameClaim ClaimOf(string name)
        {
            return _claims[name];
        }

        public DeviceList DevicesOf(string name)
        {
            return _lists[name];
        }

        public PreKeyBundle BundleOf(string name, int index)
        {
            return BundleOf(name, Id(name, index));
        }

        public PreKeyBundle BundleOf(string name, uint deviceId)
        {
            return _devices[(name, deviceId)].CreatePreKeyPublication(1).Ok().TakeBundle();
        }

        public void Introduce(AccountMessaging device, string contact, bool withSessions = true)
        {
            device.SetDevices(contact, _lists[contact]).Ok();
            if (withSessions)
            {
                Connect(device, contact);
                Connect(device, null);
            }
        }

        public void Connect(AccountMessaging device, string? contact)
        {
            foreach (AccountDevice missing in device.GetDevicesWithoutSession(contact).Ok())
            {
                device.InitializeSession(contact, missing.DeviceId, BundleOf(contact ?? NameOf(device), missing.DeviceId)).Ok();
            }
        }

        /// <summary>Sends to all devices, and returns the size of the largest message for the contact.</summary>
        public int Send(AccountMessaging device, string contact, string text)
        {
            device.SetDevices(contact, _lists[contact]);
            device.SetDevices(null, _lists[NameOf(device)]);
            Connect(device, contact);
            Connect(device, null);
            AccountSendResult result = device.Send(contact, Encoding.UTF8.GetBytes(text)).Ok();
            Assert.Empty(result.DevicesWithoutSession);
            Post(result, device);
            return result.Messages.Where(message => message.Recipient.Contact == contact).Max(message => message.Message.Length);
        }

        public void Post(AccountSendResult result, AccountMessaging sender)
        {
            foreach (DeviceMessage message in result.Messages)
            {
                _mailboxes[(message.Recipient.Contact ?? NameOf(sender), message.Recipient.DeviceId)].Enqueue(message.Message);
            }
        }

        public AccountMessage ReceiveOne(AccountMessaging device, Func<string, GroupSession?>? findGroup = null)
        {
            return device.Receive(_mailboxes[(NameOf(device), device.DeviceId)].Dequeue(), findGroup).Ok();
        }

        public byte[] TakeMessage(string name, uint deviceId)
        {
            return _mailboxes[(name, deviceId)].Dequeue();
        }

        public GroupSession CreateGroup(AccountMessaging device)
        {
            GroupSession group = new("club", device.LocalAddress, new GroupSessionOptions { Suite = suite, CryptoProvider = _provider });
            group.Initialize().Ok();
            return group;
        }

        public void Dispose()
        {
            foreach (AccountMessaging device in _devices.Values)
            {
                device.Dispose();
            }

            _key?.Dispose();
        }

        private string NameOf(AccountMessaging device)
        {
            return _devices.First(pair => ReferenceEquals(pair.Value, device)).Key.Item1;
        }
    }
}
