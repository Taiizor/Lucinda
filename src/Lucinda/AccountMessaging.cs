// <copyright file="AccountMessaging.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Utilities;

namespace Lucinda
{
    /// <summary>
    /// End-to-end encrypted conversations between users who have several devices. It uses a session of <see cref="SecureMessaging"/> between every two
    /// devices.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every device has keys of its own, and an account has a key that signs the list of its devices. Contacts compare one safety number per account,
    /// which stays the same when devices come and go. The instance stands for one device.
    /// </para>
    /// <para>
    /// The first device creates the account. Another one shows the result of <see cref="CreateLinkRequest"/> as a QR code, the first one scans it and
    /// calls <see cref="AddDevice"/>, and the new one completes this with <see cref="CompleteLink"/>.
    /// </para>
    /// <para>
    /// The server stores the device list of every account and the pre-keys of every device. Messages contain the version of the device list of the
    /// sender, and a new list travels in them, so the server cannot hide that a device was removed.
    /// </para>
    /// <para>All members are thread-safe. A state change is stored before a method returns.</para>
    /// </remarks>
    public sealed partial class AccountMessaging : IDisposable, IAsyncDisposable
    {
        private const string AccountRecord = "account";
        private const string ContactRecord = "contact";
        private const byte LinkRequestType = 7;
        private const byte LinkResponseType = 8;
        private const int LinkSecretSize = 32;

        // The gate and the lock have the same purposes as in SecureMessaging. An operation of the account may call one of the sessions, but not the
        // other way round.
        private readonly OperationGate _gate;
        private readonly object _lock = new();
        private readonly SecureMessagingOptions _options;
        private readonly SecureMessaging _messaging;
        private readonly SuiteContext _suite;
        private readonly SealedStorage? _storage;
        private readonly Dictionary<string, Contact> _contacts = new(StringComparer.Ordinal);

        // The names of the contacts by the first part of their device addresses.
        private readonly Dictionary<string, string> _names = new(StringComparer.Ordinal);
        private OwnAccount? _own;

        /// <summary>Initializes a new instance of the <see cref="AccountMessaging"/> class with default options.</summary>
        /// <exception cref="PlatformNotSupportedException">The platform has no ML-KEM or ML-DSA, and no provider is configured.</exception>
        public AccountMessaging()
            : this(new SecureMessagingOptions())
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AccountMessaging"/> class. When the options have a storage with content, everything is
        /// loaded from it.
        /// </summary>
        /// <param name="options">The options. Later changes to them have no effect.</param>
        /// <exception cref="ArgumentException">An option has an invalid value.</exception>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        /// <exception cref="InvalidOperationException">The storage cannot be read, or the storage key is wrong.</exception>
        public AccountMessaging(SecureMessagingOptions options)
            : this(options, new SecureMessaging(options), isAsync: false)
        {
            // Without an asynchronous storage the task is complete already.
            Load().AsTask().GetAwaiter().GetResult();
        }

        private AccountMessaging(SecureMessagingOptions options, SecureMessaging messaging, bool isAsync)
        {
            _options = options.Clone();
            _messaging = messaging;
            _suite = messaging.Suite;
            _storage = messaging.Storage;
            _gate = new OperationGate(nameof(AccountMessaging), isAsync);
        }

        /// <summary>Gets a value indicating whether this device belongs to an account.</summary>
        public bool HasAccount
        {
            get
            {
                lock (_lock)
                {
                    return _own is { IsRemoved: false };
                }
            }
        }

        /// <summary>Gets a value indicating whether this device was removed from its account by another one. It cannot send any more.</summary>
        public bool IsRemoved
        {
            get
            {
                lock (_lock)
                {
                    return _own is { IsRemoved: true };
                }
            }
        }

        /// <summary>Gets a value indicating whether this device has the key of the account, so that it can add and remove devices.</summary>
        public bool CanManageDevices
        {
            get
            {
                lock (_lock)
                {
                    return _own?.PrivateKey != null;
                }
            }
        }

        /// <summary>Gets the number of this device, or zero without an account.</summary>
        public uint DeviceId
        {
            get
            {
                lock (_lock)
                {
                    return _own?.DeviceId ?? 0;
                }
            }
        }

        /// <summary>
        /// Gets the name of this device that is the same for everybody. A <see cref="GroupSession"/> needs it as its local participant ID.
        /// </summary>
        /// <exception cref="InvalidOperationException">The device does not belong to an account.</exception>
        public string LocalAddress
        {
            get
            {
                lock (_lock)
                {
                    return _own != null
                        ? DeviceAddress.Create(_own.Account.AccountDigest, _own.DeviceId).ToString()
                        : throw new InvalidOperationException("The device does not belong to an account.");
                }
            }
        }

        /// <summary>
        /// Gets or sets the certificate that tells recipients who do not know the account yet how a server that they trust calls it. Create it with
        /// <see cref="SenderCertificateIssuer.Issue(string, DeviceList, byte[], TimeSpan)"/>.
        /// </summary>
        public SenderCertificate? SenderCertificate
        {
            get => _messaging.SenderCertificate;
            set => _messaging.SenderCertificate = value;
        }

        /// <summary>Gets the sessions between the devices, so that tests can send unusual messages.</summary>
        internal SecureMessaging Messaging => _messaging;

        /// <summary>Gets or sets the secret of the pending link request. It is only kept in memory. Tests restore the one of an earlier version.</summary>
        internal byte[]? LinkSecret { get; set; }

        // ---------- Devices of the local user ----------

        /// <summary>Creates an account with this device as its first one.</summary>
        /// <returns><c>true</c>, or a failure when the device belongs to an account already.</returns>
        public CryptoResult<bool> CreateAccount()
        {
            return _gate.Run("Creating the account", () => CreateAccountCore());
        }

        /// <summary>
        /// Starts to add this device to an account that exists. Show the result as a QR code, and only to the other device: whoever can read it could
        /// add this device to a wrong account. The request is valid until it is completed or the instance is disposed.
        /// </summary>
        /// <returns>The request, which has less than 200 bytes.</returns>
        public CryptoResult<byte[]> CreateLinkRequest()
        {
            return _gate.Run("Creating the link request", () => CreateLinkRequestCore());
        }

        /// <summary>
        /// Adds a device to the account. Upload <see cref="GetDeviceList"/> afterwards. When the result gets lost, the method can be called again.
        /// </summary>
        /// <param name="linkRequest">The request, which has to come directly from the screen of the new device.</param>
        /// <param name="canManageDevices">
        /// Whether the new device gets the key of the account as well. Then two devices can change the list. When they do it at the same time, one of the
        /// changes is lost.
        /// </param>
        /// <returns>The encrypted response for the new device. It may travel through the server.</returns>
        public CryptoResult<byte[]> AddDevice(byte[] linkRequest, bool canManageDevices = false)
        {
            return _gate.Run("Adding the device", () => AddDeviceCore(linkRequest, canManageDevices));
        }

        /// <summary>Completes what <see cref="CreateLinkRequest"/> has started. The device then knows all contacts of the other one.</summary>
        /// <param name="linkResponse">The result of <see cref="AddDevice"/>.</param>
        /// <returns><c>true</c>, or a failure when the response is not from the device that has read the request.</returns>
        public CryptoResult<bool> CompleteLink(byte[] linkResponse)
        {
            return _gate.Run("Linking the device", () => CompleteLinkCore(linkResponse));
        }

        /// <summary>
        /// Removes another device from the account, for example a lost one. Upload <see cref="GetDeviceList"/> afterwards, and call
        /// <see cref="UpdateGroup"/> for all groups. Contacts learn about it at the latest with the next message from another device.
        /// </summary>
        /// <param name="deviceId">The number of the device.</param>
        /// <returns><c>true</c>, or <c>false</c> when there is no such device.</returns>
        public CryptoResult<bool> RemoveDevice(uint deviceId)
        {
            return _gate.Run("Removing the device", () => RemoveDeviceCore(deviceId));
        }

        /// <summary>Gets the signed list of the own devices for the server. Upload it after every change.</summary>
        /// <returns>The list.</returns>
        public CryptoResult<DeviceList> GetDeviceList()
        {
            return Read("Reading the device list", () => RequireAccount().Devices);
        }

        /// <summary>Creates pre-keys of this device for the server. See <see cref="SecureMessaging.CreatePreKeyPublication"/>.</summary>
        /// <param name="oneTimePreKeyCount">The number of one-time pre-keys, or <c>null</c> for the number in the options.</param>
        /// <returns>The publication, which contains only public keys.</returns>
        public CryptoResult<PreKeyPublication> CreatePreKeyPublication(int? oneTimePreKeyCount = null)
        {
            return _gate.Run("Creating the pre-key publication", () => CreatePreKeyPublicationCore(oneTimePreKeyCount));
        }

        // ---------- Contacts ----------

        /// <summary>
        /// Adds a contact, or updates its devices. The first account that uses a name is trusted. Compare the safety number to detect a server that has
        /// given the list of somebody else.
        /// </summary>
        /// <param name="contact">The name of the contact, or <c>null</c> for the devices of the local user.</param>
        /// <param name="devices">The device list from the server.</param>
        /// <returns>
        /// <c>true</c> when the list is new, <c>false</c> when it was known or is older, or a failure with <see cref="CryptoErrorCode.IdentityChanged"/>
        /// when it belongs to another account.
        /// </returns>
        public CryptoResult<bool> SetDevices(string? contact, DeviceList devices)
        {
            return _gate.Run("Setting the devices", () => SetDevicesCore(contact, devices));
        }

        /// <summary>Lists the contacts.</summary>
        /// <returns>The names of the contacts.</returns>
        public IReadOnlyList<string> ListContacts()
        {
            lock (_lock)
            {
                return [.. _contacts.Keys];
            }
        }

        /// <summary>Lists the devices with which there is no session yet.</summary>
        /// <param name="contact">The name of the contact, or <c>null</c> for the other devices of the local user.</param>
        /// <returns>The devices. The server has a bundle for each of them.</returns>
        public CryptoResult<IReadOnlyList<AccountDevice>> GetDevicesWithoutSession(string? contact)
        {
            return Read<IReadOnlyList<AccountDevice>>("Reading the devices", () =>
                [.. OtherDevices(contact).Where(device => !_messaging.HasSession(device.Address)).Select(device => new AccountDevice(contact, device.DeviceId))]);
        }

        /// <summary>
        /// Starts a session with a device. The bundle has to belong to a device in the signed list, so a server cannot insert one of its own.
        /// </summary>
        /// <param name="contact">The name of the contact, or <c>null</c> for another device of the local user.</param>
        /// <param name="deviceId">The number of the device.</param>
        /// <param name="bundle">A bundle of the device that nobody else has used.</param>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> InitializeSession(string? contact, uint deviceId, PreKeyBundle bundle)
        {
            return _gate.Run("Starting the session", () => InitializeSessionCore(contact, deviceId, bundle));
        }

        /// <summary>Forgets a contact and all sessions with it.</summary>
        /// <param name="contact">The name of the contact.</param>
        /// <returns><c>true</c> when the contact existed.</returns>
        public CryptoResult<bool> RemoveContact(string contact)
        {
            return _gate.Run("Removing the contact", () => RemoveContactCore(contact));
        }

        /// <summary>
        /// Gets the number that both users compare over another channel. It belongs to the two accounts, and does not depend on their devices.
        /// </summary>
        /// <param name="contact">The name of the contact.</param>
        /// <returns>The number, which has 60 digits.</returns>
        public CryptoResult<string> GetSafetyNumber(string contact)
        {
            return Read("Computing the safety number", () => SafetyNumber.Compute(RequireAccount().Account.AccountDigest, RequireContact(contact).AccountDigest));
        }

        /// <summary>Compares the number of the contact with the own one, and remembers a successful comparison.</summary>
        /// <param name="contact">The name of the contact.</param>
        /// <param name="safetyNumber">The number that the contact has read out.</param>
        /// <returns><c>true</c>, or a failure when the numbers differ.</returns>
        public CryptoResult<bool> VerifySafetyNumber(string contact, string safetyNumber)
        {
            return _gate.Run("Comparing the safety number", () => VerifySafetyNumberCore(contact, safetyNumber));
        }

        /// <summary>Tells whether the user has compared the safety number.</summary>
        /// <param name="contact">The name of the contact.</param>
        /// <returns><c>true</c> when the account is verified.</returns>
        public bool IsVerified(string contact)
        {
            lock (_lock)
            {
                return contact != null && _contacts.TryGetValue(contact, out Contact? record) && record.IsVerified;
            }
        }

        /// <summary>
        /// Gets the safety number for another account that has used the name of a contact. This happens when somebody creates a new account, or pretends to
        /// be the contact.
        /// </summary>
        /// <param name="contact">The name of the contact.</param>
        /// <returns>The number, or a failure when there is no other account.</returns>
        public CryptoResult<string> GetPendingSafetyNumber(string contact)
        {
            return Read("Computing the safety number", () =>
                SafetyNumber.Compute(RequireAccount().Account.AccountDigest, RequirePending(RequireContact(contact)).GetAccountDigest(_suite)));
        }

        /// <summary>Replaces the account of a contact after the user has compared the new safety number.</summary>
        /// <param name="contact">The name of the contact.</param>
        /// <param name="safetyNumber">The number that the contact has read out.</param>
        /// <returns><c>true</c>, or a failure when the numbers differ.</returns>
        public CryptoResult<bool> AcceptNewAccount(string contact, string safetyNumber)
        {
            return _gate.Run("Accepting the new account", () => AcceptNewAccountCore(contact, safetyNumber));
        }

        // ---------- Messages ----------

        /// <summary>
        /// Encrypts a message for all devices of a contact, and a copy for the other devices of the local user.
        /// </summary>
        /// <param name="contact">The name of the contact, or <c>null</c> to send something only to the own devices.</param>
        /// <param name="data">The data.</param>
        /// <returns>The messages, and the devices that do not get one.</returns>
        public CryptoResult<AccountSendResult> Send(string? contact, byte[] data)
        {
            return _gate.Run("Encrypting the message", () => SendCore(contact, data));
        }

        /// <summary>
        /// Decrypts a message. The transport does not have to know who sent it.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <param name="findGroup">
        /// Returns the group session for a group identifier, or <c>null</c> when there is none. It is needed when group members send their sender keys.
        /// </param>
        /// <returns>
        /// The message, or a failure. <see cref="CryptoErrorCode.UnknownSender"/> means that the account is unknown and has no certificate: use
        /// <see cref="IdentifySender"/> and <see cref="SetDevices"/>, and receive the message again.
        /// </returns>
        public CryptoResult<AccountMessage> Receive(byte[] message, Func<string, GroupSession?>? findGroup = null)
        {
            return _gate.Run("Decrypting the message", () => ReceiveCore(message, null, findGroup));
        }

        /// <summary>
        /// Decrypts a message, and lets the application store it before its key is deleted. Otherwise a crash between the two could lose the message.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <param name="store">
        /// Stores the message. When it throws, the method fails and the message can be received again. Until it returns, this instance can only be
        /// used for reading. When the message contains a sender key, the group has it already, and has to be stored as well.
        /// </param>
        /// <param name="findGroup">Returns the group session for a group identifier. See <see cref="Receive(byte[], Func{string, GroupSession?}?)"/>.</param>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> Receive(byte[] message, Action<AccountMessage> store, Func<string, GroupSession?>? findGroup = null)
        {
            return _gate.Run("Decrypting the message", () => ReceiveAndStore(
                message,
                store == null ? null : received =>
                {
                    store(received);
                    return Task.CompletedTask;
                },
                findGroup));
        }

        /// <summary>Finds out who sent a message, without receiving it.</summary>
        /// <param name="message">The received message.</param>
        /// <returns>What is known about the sender.</returns>
        public CryptoResult<AccountSender> IdentifySender(byte[] message)
        {
            return Read("Identifying the sender", () => Unwrap(_messaging.PeekAccountContent(Required(message, nameof(message)), (address, initiator, data) =>
            {
                if (address != null)
                {
                    return new AccountSender(Resolve(address), null, null);
                }

                AccountContent content = AccountContent.Read(data);
                DeviceList? devices = content.DeviceList?.Verify(_suite);
                Contact? account = devices == null ? null : FindAccount(DeviceAddress.AccountOf(devices.GetAccountDigest(_suite)));
                uint? deviceId = (devices ?? account?.Devices)?.FindDevice(initiator!.Identity.Digest);
                AccountDevice? sender = account == null || deviceId == null
                    ? null
                    : new AccountDevice(account.Name.Length == 0 ? null : account.Name, deviceId.Value);
                return new AccountSender(sender, devices == null ? null : CertifiedName(initiator!, devices.GetAccountDigest(_suite)), devices);
            })));
        }

        // ---------- Groups ----------

        /// <summary>
        /// Makes the devices of the given contacts, and the own other devices, the members of a group. Call it when the group changes, and when the
        /// devices of a member have changed. When a device is gone, the group demands a new sender key, which has to be sent with
        /// <see cref="SendGroupKey"/>.
        /// </summary>
        /// <param name="group">The group session, whose local participant ID has to be <see cref="LocalAddress"/>.</param>
        /// <param name="contacts">The names of the contacts in the group, without the local user.</param>
        /// <returns><c>true</c> when the members have changed.</returns>
        public CryptoResult<bool> UpdateGroup(GroupSession group, IEnumerable<string> contacts)
        {
            return Read("Updating the group", () =>
            {
                RequireOwnGroup(group);
                HashSet<string> wanted = [.. Required(contacts, nameof(contacts)).Append(null).SelectMany(OtherDevices).Select(device => device.Address)];
                string[] removed = [.. group.GetParticipants().Where(participant => !wanted.Contains(participant))];
                string[] added = [.. wanted.Where(participant => !group.HasParticipant(participant))];
                Array.ForEach(removed, participant => group.RemoveParticipant(participant));
                Array.ForEach(added, participant => Unwrap(group.AddParticipant(participant)));
                return removed.Length + added.Length > 0;
            });
        }

        /// <summary>Encrypts the sender key of a group for all devices of all members.</summary>
        /// <param name="group">The group session.</param>
        /// <returns>The messages, and the devices that do not get one.</returns>
        public CryptoResult<AccountSendResult> SendGroupKey(GroupSession group)
        {
            return _gate.Run("Encrypting the group key", () => SendGroupKeyCore(group));
        }

        /// <summary>Finds the contact for the sender of a group message.</summary>
        /// <param name="address">The <see cref="ReceivedGroupMessage.SenderId"/> of the message.</param>
        /// <returns>The device, or <c>null</c> when it is unknown.</returns>
        public AccountDevice? Resolve(string address)
        {
            lock (_lock)
            {
                DeviceAddress? parsed = DeviceAddress.Parse(address);
                Contact? account = parsed == null ? null : FindAccount(parsed.Value.Account);
                return account == null ? null : new AccountDevice(account.Name.Length == 0 ? null : account.Name, parsed!.Value.DeviceId);
            }
        }

        /// <summary>Wipes the keys from memory.</summary>
        public void Dispose()
        {
            if (_gate.Close())
            {
                Wipe();
                _messaging.Dispose();
            }
        }

        /// <summary>Wipes the keys from memory after the running operation has ended.</summary>
        /// <returns>A task that ends when the keys are wiped.</returns>
        public async ValueTask DisposeAsync()
        {
            if (await _gate.CloseAsync().ConfigureAwait(false))
            {
                Wipe();
                await _messaging.DisposeAsync().ConfigureAwait(false);
            }
        }

        private void Wipe()
        {
            lock (_lock)
            {
                CryptoHelpers.SecureClear(_own?.PrivateKey);
                CryptoHelpers.SecureClear(LinkSecret);
            }
        }

        // ---------- Operations ----------
        private async ValueTask<bool> CreateAccountCore()
        {
            RequireNoAccount();
            PublicIdentity identity = await EnsureIdentity().ConfigureAwait(false);
            using AsymmetricKeyPair key = _suite.Signer.GenerateKeyPair();
            await CommitOwn(new OwnAccount(
                1,
                Contact.Create(_suite, string.Empty, DeviceList.Create(_suite, key, identity, Now())),
                [.. key.PrivateKey])).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<byte[]> CreateLinkRequestCore()
        {
            RequireNoAccount();
            PublicIdentity identity = await EnsureIdentity().ConfigureAwait(false);
            CryptoHelpers.SecureClear(LinkSecret);
            LinkSecret = SecureRandom.GenerateBytes(LinkSecretSize);
            using WireWriter writer = new();
            _suite.WriteHeader(writer);
            return writer.Byte(LinkRequestType).Raw(identity.AgreementKey).Raw(identity.SigningKeyHash).Raw(LinkSecret).ToArray();
        }

        private async ValueTask<byte[]> AddDeviceCore(byte[] linkRequest, bool canManageDevices = false)
        {
            OwnAccount own = RequireManager();
            WireReader reader = new(Required(linkRequest, nameof(linkRequest)));
            _suite.ReadHeader(reader);
            if (reader.Byte() != LinkRequestType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a link request.");
            }

            PublicIdentity identity = new(
                _suite,
                reader.Raw(_suite.Agreement.PublicKeySize),
                reader.Raw(PublicIdentity.SigningKeyHashSize));
            byte[] secret = reader.Raw(LinkSecretSize);
            reader.End();

            uint? known = own.Devices.FindDevice(identity.Digest);
            if (known == null)
            {
                using AsymmetricKeyPair key = own.GetKeyPair();
                own = own with { Account = own.Account.WithDevices(own.Devices.Add(_suite, key, identity.Digest, Now())) };
                await CommitOwn(own).ConfigureAwait(false);
            }

            using WireWriter payload = new();
            payload
                .Vector(own.Devices.ToBytes())
                .Optional(canManageDevices ? own.PrivateKey : null)
                .UInt32((uint)_contacts.Count);
            foreach (Contact contact in _contacts.Values)
            {
                payload.Vector(contact.Serialize(_suite));
            }

            using WireWriter writer = new();
            _suite.WriteHeader(writer);
            return writer.Byte(LinkResponseType).Raw(SealLinkResponse(secret, identity, payload.ToArray())).ToArray();
        }

        private async ValueTask<bool> CompleteLinkCore(byte[] linkResponse)
        {
            RequireNoAccount();
            PublicIdentity identity = _messaging.LocalIdentity
                ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, "Call CreateLinkRequest first.");
            byte[] secret = LinkSecret
                ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, "Call CreateLinkRequest first.");
            WireReader reader = new(Required(linkResponse, nameof(linkResponse)));
            _suite.ReadHeader(reader);
            if (reader.Byte() != LinkResponseType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a link response.");
            }

            WireReader payload = new(OpenLinkResponse(secret, identity, reader.Rest()));
            DeviceList devices = DeviceList.Read(payload.Vector()).Verify(_suite);
            byte[]? privateKey = payload.Optional();
            uint deviceId = devices.FindDevice(identity.Digest)
                ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The device list does not contain this device.");
            Contact[] contacts = new Contact[payload.Count(4)];
            for (int i = 0; i < contacts.Length; i++)
            {
                contacts[i] = Contact.Deserialize(_suite, payload.Vector()) with { Acknowledged = new Dictionary<uint, long>() };
            }

            payload.End();
            foreach (Contact contact in contacts)
            {
                await CommitContact(contact).ConfigureAwait(false);
            }

            await CommitOwn(new OwnAccount(deviceId, Contact.Create(_suite, string.Empty, devices), privateKey)).ConfigureAwait(false);
            CryptoHelpers.SecureClear(LinkSecret);
            LinkSecret = null;
            return true;
        }

        private async ValueTask<bool> RemoveDeviceCore(uint deviceId)
        {
            OwnAccount own = RequireManager();
            if (deviceId == own.DeviceId)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "A device cannot remove itself.");
            }

            if (own.Devices.FindIdentity(deviceId) == null)
            {
                return false;
            }

            using AsymmetricKeyPair key = own.GetKeyPair();
            Contact previous = own.Account;
            own = own with { Account = previous.WithDevices(own.Devices.Remove(_suite, key, deviceId, Now())) };
            await CommitOwn(own).ConfigureAwait(false);
            await ForgetRemovedDevices(previous, own.Account).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<bool> SetDevicesCore(string? contact, DeviceList devices)
        {
            OwnAccount own = RequireAccount();
            Required(devices, nameof(devices)).Verify(_suite);
            if (contact == null)
            {
                return CryptoHelpers.ConstantTimeEquals(devices.AccountKey, own.Devices.AccountKey)
                    ? await MergeOwnDevices(devices).ConfigureAwait(false)
                    : throw new ProtocolException(CryptoErrorCode.IdentityChanged, "The device list belongs to another account.");
            }

            Contact? previous = _contacts.GetValueOrDefault(Guarded.RequireName(contact, nameof(contact)));
            Contact next = await FindOrCreate(contact, devices).ConfigureAwait(false);
            if (ReferenceEquals(next, previous))
            {
                return false;
            }

            await CommitContact(next).ConfigureAwait(false);
            if (previous != null)
            {
                await ForgetRemovedDevices(previous, next).ConfigureAwait(false);
            }

            return true;
        }

        private async ValueTask<bool> InitializeSessionCore(string? contact, uint deviceId, PreKeyBundle bundle)
        {
            Contact account = RequireDevices(contact);
            byte[] identity = account.Devices!.FindIdentity(deviceId)
                ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The account has no such device.");
            return CryptoHelpers.ConstantTimeEquals(Required(bundle, nameof(bundle)).GetIdentityDigest(_suite), identity)
                ? Unwrap(await _messaging.InitializeSessionAsync(DeviceAddress.Create(account.AccountDigest, deviceId).ToString(), bundle).ConfigureAwait(false))
                : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The bundle does not belong to the device in the signed list.");
        }

        private async ValueTask<bool> RemoveContactCore(string contact)
        {
            if (!_contacts.TryGetValue(Guarded.RequireName(contact, nameof(contact)), out Contact? record))
            {
                return false;
            }

            if (_storage != null)
            {
                await _storage.Delete(ContactRecord, contact).ConfigureAwait(false);
            }

            lock (_lock)
            {
                _contacts.Remove(contact);
                _names.Remove(DeviceAddress.AccountOf(record.AccountDigest));
            }

            await ForgetRemovedDevices(record, null).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<bool> VerifySafetyNumberCore(string contact, string safetyNumber)
        {
            Contact record = RequireContact(contact);
            RequireSafetyNumber(record.AccountDigest, safetyNumber);
            await CommitContact(record with { IsVerified = true }).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<bool> AcceptNewAccountCore(string contact, string safetyNumber)
        {
            Contact previous = RequireContact(contact);
            Contact next = Contact.Create(_suite, contact, RequirePending(previous)) with { IsVerified = true };
            RequireSafetyNumber(next.AccountDigest, safetyNumber);
            await CommitContact(next).ConfigureAwait(false);
            await ForgetRemovedDevices(previous, null).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<AccountSendResult> SendCore(string? contact, byte[] data)
        {
            Required(data, nameof(data));
            Contact? recipient = contact == null ? null : RequireDevices(contact);
            List<DeviceMessage> messages = [];
            List<AccountDevice> missing = [];
            if (recipient != null)
            {
                await SendToAll(contact, AccountContentKind.Data, null, data, messages, missing).ConfigureAwait(false);
                if (messages.Count == 0)
                {
                    throw new ProtocolException(CryptoErrorCode.NoSession, "There is no session with any device of the contact.");
                }
            }

            CopiedRecipient? copied = recipient == null ? null : new CopiedRecipient(contact!, recipient.AccountDigest, recipient.IsVerified);
            await SendToAll(null, AccountContentKind.Copy, copied, data, messages, missing).ConfigureAwait(false);
            return new AccountSendResult(messages, missing);
        }

        private async ValueTask<AccountSendResult> SendGroupKeyCore(GroupSession group)
        {
            RequireOwnGroup(group);
            byte[] key = Unwrap(group.CreateDistributionMessage());
            List<DeviceMessage> messages = [];
            List<AccountDevice> missing = [];
            foreach (string participant in group.GetParticipants())
            {
                DeviceAddress address = DeviceAddress.Parse(participant) ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The group has a member that is not a device.");
                Contact account = FindAccount(address.Account)
                    ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The group has a member of an unknown account. Call UpdateGroup first.");
                await SendTo(account, address.DeviceId, AccountContentKind.GroupKey, null, key, messages, missing).ConfigureAwait(false);
            }

            return new AccountSendResult(messages, missing);
        }

        /// <summary>This waits for the other operations of the account, because both classes write to the same storage.</summary>
        private async ValueTask<PreKeyPublication> CreatePreKeyPublicationCore(int? oneTimePreKeyCount)
        {
            return Unwrap(await _messaging.CreatePreKeyPublicationAsync(oneTimePreKeyCount).ConfigureAwait(false));
        }

        private async ValueTask<bool> ReceiveAndStore(byte[] message, Func<AccountMessage, Task>? store, Func<string, GroupSession?>? findGroup)
        {
            await ReceiveCore(message, Required(store, nameof(store)), findGroup).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<AccountMessage> ReceiveCore(byte[] message, Func<AccountMessage, Task>? store, Func<string, GroupSession?>? findGroup)
        {
            RequireAccount();
            Contact? introduced = null;
            Contact? before = null;
            Contact? after = null;
            CryptoResult<AccountMessage> result = await _messaging.ReceiveAccountContent(
                Required(message, nameof(message)),
                async (initiator, data) =>
                {
                    (introduced, uint deviceId) = await IdentifyDevice(initiator, AccountContent.Read(data)).ConfigureAwait(false);
                    return DeviceAddress.Create(introduced.AccountDigest, deviceId).ToString();
                },
                async (address, data) =>
                {
                    AccountContent content = AccountContent.Read(data);
                    (before, after, uint deviceId) = UpdateSender(address, content, introduced);
                    string? name = after.Name.Length == 0 ? null : after.Name;
                    bool changed = !ReferenceEquals(before?.Devices, after.Devices);
                    Func<AccountMessage> complete = await Interpret(new AccountDevice(name, deviceId), address, content, changed, findGroup).ConfigureAwait(false);
                    if (store != null)
                    {
                        AccountMessage stored = complete();
                        await store(stored).ConfigureAwait(false);
                        complete = () => stored;
                    }

                    await Commit(after).ConfigureAwait(false);
                    return complete;
                }).ConfigureAwait(false);
            AccountMessage received = Unwrap(result);
            if (before != null)
            {
                await ForgetRemovedDevices(before, after).ConfigureAwait(false);
            }

            return received;
        }

        // ---------- Receiving ----------

        /// <summary>
        /// Finds the account and the device of the sender of a first message. A new account is not stored here, but together with the message.
        /// </summary>
        private async ValueTask<(Contact Account, uint DeviceId)> IdentifyDevice(SealedIdentity initiator, AccountContent content)
        {
            DeviceList? devices = content.DeviceList?.Verify(_suite);
            Contact account;
            if (devices == null)
            {
                account = _contacts.Values.Append(_own!.Account).FirstOrDefault(candidate => candidate.Devices?.FindDevice(initiator.Identity.Digest) != null)
                    ?? throw new ProtocolException(CryptoErrorCode.UnknownSender, "The sender is unknown, and the message has no device list.");
            }
            else
            {
                byte[] digest = devices.GetAccountDigest(_suite);
                account = FindAccount(DeviceAddress.AccountOf(digest)) is { } known
                    ? known.WithDevices(devices)
                    : await FindOrCreate(
                        CertifiedName(initiator, digest)
                            ?? throw new ProtocolException(
                                CryptoErrorCode.UnknownSender,
                                "The sender is unknown. Choose a name with the help of IdentifySender, and pass it to SetDevices."),
                        devices).ConfigureAwait(false);
            }

            uint deviceId = account.Devices!.FindDevice(initiator.Identity.Digest)
                ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sending device does not belong to the account, or was removed from it.");
            return (account, deviceId);
        }

        /// <summary>
        /// Returns what is known about the sender before and after the message. This fails when the device does not belong to the latest device list.
        /// </summary>
        private (Contact? Before, Contact After, uint DeviceId) UpdateSender(string address, AccountContent content, Contact? introduced)
        {
            DeviceAddress parsed = DeviceAddress.Parse(address) ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sender is not a device of an account.");
            Contact? before = FindAccount(parsed.Account);
            Contact after = before ?? introduced
                ?? throw new ProtocolException(CryptoErrorCode.UnknownSender, "The account of the sender is unknown.");
            if (content.DeviceList != null)
            {
                after = CryptoHelpers.ConstantTimeEquals(content.DeviceList.GetAccountDigest(_suite), after.AccountDigest)
                    ? after.WithDevices(content.DeviceList.Verify(_suite))
                    : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The device list belongs to another account.");
            }

            return after.Devices?.FindIdentity(parsed.DeviceId) != null
                ? (before, after.WithAcknowledged(parsed.DeviceId, content.KnownVersion), parsed.DeviceId)
                : throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sending device was removed from its account.");
        }

        private async ValueTask<Func<AccountMessage>> Interpret(
            AccountDevice sender,
            string address,
            AccountContent content,
            bool devicesChanged,
            Func<string, GroupSession?>? findGroup)
        {
            switch (content.Kind)
            {
                case AccountContentKind.Copy when sender.Contact != null:
                    throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "Only own devices can send copies.");

                case AccountContentKind.Copy:
                    await RememberRecipient(content.Recipient).ConfigureAwait(false);
                    return () => new AccountMessage(sender, content.Data, content.Recipient?.Name, null, devicesChanged);

                case AccountContentKind.GroupKey:
                    string groupId = GroupSession.ReadGroupId(_suite, content.Data);
                    GroupSession group = findGroup?.Invoke(groupId)
                        ?? throw new ProtocolException(CryptoErrorCode.NotAMember, $"The message contains a sender key for the unknown group '{groupId}'.");
                    Func<bool> add = group.PrepareDistribution(address, content.Data);
                    return () =>
                    {
                        add();
                        return new AccountMessage(sender, [], null, groupId, devicesChanged);
                    };

                default:
                    return () => new AccountMessage(sender, content.Data, null, null, devicesChanged);
            }
        }

        /// <summary>
        /// Another own device has written to a contact. When the contact is new here, its account is known from now on, so the server cannot give
        /// this device another one.
        /// </summary>
        private async ValueTask RememberRecipient(CopiedRecipient? recipient)
        {
            if (recipient == null)
            {
                return;
            }

            Contact? known = _contacts.GetValueOrDefault(recipient.Name);
            if (known == null)
            {
                if (FindAccount(DeviceAddress.AccountOf(recipient.AccountDigest)) == null)
                {
                    await CommitContact(new Contact(recipient.Name, recipient.AccountDigest, null, recipient.IsVerified, null, new Dictionary<uint, long>())).ConfigureAwait(false);
                }
            }
            else if (recipient.IsVerified && !known.IsVerified && CryptoHelpers.ConstantTimeEquals(known.AccountDigest, recipient.AccountDigest))
            {
                await CommitContact(known with { IsVerified = true }).ConfigureAwait(false);
            }
        }

        private string? CertifiedName(SealedIdentity initiator, byte[] accountDigest)
        {
            SenderCertificate? certificate = initiator.Certificate == null ? null : SenderCertificate.Read(initiator.Certificate);
            return certificate?.Certifies(_suite, accountDigest, _options.SenderCertificateKeys, _options.Clock()) == true ? certificate.UserId : null;
        }

        // ---------- Sending ----------
        private async ValueTask SendToAll(
            string? contact,
            AccountContentKind kind,
            CopiedRecipient? copied,
            byte[] data,
            List<DeviceMessage> messages,
            List<AccountDevice> missing)
        {
            Contact account = RequireDevices(contact);
            foreach ((uint deviceId, _) in OtherDevices(contact))
            {
                await SendTo(account, deviceId, kind, copied, data, messages, missing).ConfigureAwait(false);
            }
        }

        private async ValueTask SendTo(
            Contact account,
            uint deviceId,
            AccountContentKind kind,
            CopiedRecipient? copied,
            byte[] data,
            List<DeviceMessage> messages,
            List<AccountDevice> missing)
        {
            OwnAccount own = RequireAccount();
            AccountDevice device = new(account.Name.Length == 0 ? null : account.Name, deviceId);
            string address = DeviceAddress.Create(account.AccountDigest, deviceId).ToString();
            bool isCurrent = account.Acknowledged.GetValueOrDefault(deviceId) >= own.Devices.Version;
            AccountContent content = new(account.Devices?.Version ?? 0, isCurrent ? null : own.Devices, kind, copied, data);
            CryptoResult<byte[]> message = _messaging.HasSession(address)
                ? await _messaging.SendAccountContent(address, content.ToBytes()).ConfigureAwait(false)
                : CryptoResult<byte[]>.Failure("There is no session.", CryptoErrorCode.NoSession);
            if (message.IsSuccess)
            {
                messages.Add(new DeviceMessage(device, message.Value));
            }
            else if (message.ErrorCode == CryptoErrorCode.NoSession)
            {
                missing.Add(device);
            }
            else
            {
                Unwrap(message);
            }
        }

        // ---------- State ----------
        private IEnumerable<(uint DeviceId, string Address)> OtherDevices(string? contact)
        {
            Contact account = RequireDevices(contact);
            return account.Devices!.Entries
                .Where(entry => contact != null || entry.DeviceId != _own!.DeviceId)
                .Select(entry => (entry.DeviceId, DeviceAddress.Create(account.AccountDigest, entry.DeviceId).ToString()));
        }

        private Contact RequireDevices(string? contact)
        {
            OwnAccount own = RequireAccount();
            Contact account = contact == null ? own.Account : RequireContact(contact);
            return account.Devices != null
                ? account
                : throw new ProtocolException(CryptoErrorCode.NoSession, "The devices of the contact are unknown. Get the list from the server, and call SetDevices.");
        }

        private Contact RequireContact(string contact)
        {
            return _contacts.TryGetValue(Guarded.RequireName(contact, nameof(contact)), out Contact? record)
                ? record
                : throw new ProtocolException(CryptoErrorCode.NoSession, "The contact is unknown. Get its device list from the server, and call SetDevices.");
        }

        private OwnAccount RequireAccount()
        {
            OwnAccount own = _own ?? throw new ProtocolException(CryptoErrorCode.NoIdentity, "Create an account or link the device to one first.");
            return own.IsRemoved
                ? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "This device was removed from the account.")
                : own;
        }

        private OwnAccount RequireManager()
        {
            OwnAccount own = RequireAccount();
            return own.PrivateKey != null
                ? own
                : throw new ProtocolException(CryptoErrorCode.InvalidArgument, "This device does not have the key of the account.");
        }

        private void RequireNoAccount()
        {
            if (_own != null)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The device belongs to an account already.");
            }
        }

        private void RequireOwnGroup(GroupSession group)
        {
            if (Required(group, nameof(group)).LocalParticipantId != LocalAddress)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The local participant ID of the group has to be LocalAddress.");
            }
        }

        private void RequireSafetyNumber(byte[] accountDigest, string safetyNumber)
        {
            string expected = SafetyNumber.Compute(RequireAccount().Account.AccountDigest, accountDigest);
            if (!SafetyNumber.AreEqual(expected, Required(safetyNumber, nameof(safetyNumber))))
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The safety number does not match.");
            }
        }

        private static DeviceList RequirePending(Contact contact)
        {
            return contact.Pending
                ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, "No other account has used the name of the contact.");
        }

        private async ValueTask<PublicIdentity> EnsureIdentity()
        {
            if (!_messaging.HasIdentity)
            {
                Unwrap(await _messaging.CreateIdentityAsync().ConfigureAwait(false));
            }

            return _messaging.LocalIdentity!;
        }

        private Contact? FindAccount(string account)
        {
            return _own != null && DeviceAddress.AccountOf(_own.Account.AccountDigest) == account
                ? _own.Account
                : _names.TryGetValue(account, out string? name) ? _contacts[name] : null;
        }

        /// <summary>
        /// Returns the contact with the new device list. A different account under the same name is recorded, and the operation fails.
        /// </summary>
        private async ValueTask<Contact> FindOrCreate(string name, DeviceList devices)
        {
            byte[] digest = devices.GetAccountDigest(_suite);
            Contact? sameAccount = FindAccount(DeviceAddress.AccountOf(digest));
            if (sameAccount != null)
            {
                return sameAccount.Name == name
                    ? sameAccount.WithDevices(devices)
                    : throw new ProtocolException(
                        CryptoErrorCode.InvalidArgument,
                        sameAccount.Name.Length == 0 ? "This is the account of the local user." : $"The account is known as '{sameAccount.Name}'.");
            }

            if (_contacts.TryGetValue(name, out Contact? known))
            {
                await CommitContact(known with { Pending = devices }).ConfigureAwait(false);
                throw new ProtocolException(CryptoErrorCode.IdentityChanged, "The contact has another account now. Compare the safety number before you accept it.");
            }

            return Contact.Create(_suite, name, devices);
        }

        private async ValueTask<bool> MergeOwnDevices(DeviceList devices)
        {
            Contact previous = _own!.Account;
            Contact next = previous.WithDevices(devices);
            if (ReferenceEquals(next, previous))
            {
                return false;
            }

            await CommitOwn(_own with { Account = next }).ConfigureAwait(false);
            await ForgetRemovedDevices(previous, next).ConfigureAwait(false);
            return true;
        }

        /// <summary>
        /// Deletes the sessions with devices that are gone. Their numbers are not used again, unless a user restores an old backup with an old list. So the identity
        /// counts, and not only the number.
        /// </summary>
        private async ValueTask ForgetRemovedDevices(Contact before, Contact? after)
        {
            foreach (DeviceEntry device in before.Devices?.Entries ?? [])
            {
                if (!CryptoHelpers.ConstantTimeEquals(after?.Devices?.FindIdentity(device.DeviceId), device.IdentityDigest))
                {
                    Unwrap(await _messaging.ForgetPeerAsync(DeviceAddress.Create(before.AccountDigest, device.DeviceId).ToString()).ConfigureAwait(false));
                }
            }
        }

        private async ValueTask Commit(Contact contact)
        {
            if (contact.Name.Length == 0)
            {
                await CommitOwn(_own! with { Account = contact }).ConfigureAwait(false);
            }
            else
            {
                await CommitContact(contact).ConfigureAwait(false);
            }
        }

        private async ValueTask CommitOwn(OwnAccount own)
        {
            if (_storage != null)
            {
                await _storage.Store(AccountRecord, string.Empty, own.Serialize(_suite)).ConfigureAwait(false);
            }

            lock (_lock)
            {
                _own = own;
            }
        }

        private async ValueTask CommitContact(Contact contact)
        {
            if (_storage != null)
            {
                await _storage.Store(ContactRecord, contact.Name, contact.Serialize(_suite)).ConfigureAwait(false);
            }

            lock (_lock)
            {
                if (_contacts.TryGetValue(contact.Name, out Contact? previous))
                {
                    _names.Remove(DeviceAddress.AccountOf(previous.AccountDigest));
                }

                _contacts[contact.Name] = contact;
                _names[DeviceAddress.AccountOf(contact.AccountDigest)] = contact.Name;
            }
        }

        private async ValueTask Load()
        {
            if (_storage == null)
            {
                return;
            }

            try
            {
                byte[]? account = await _storage.Load(AccountRecord, string.Empty).ConfigureAwait(false);
                if (account != null)
                {
                    _own = OwnAccount.Deserialize(_suite, account);
                    CryptoHelpers.SecureClear(account);
                }

                await foreach (byte[] data in _storage.LoadAll(ContactRecord).ConfigureAwait(false))
                {
                    Contact contact = Contact.Deserialize(_suite, data);
                    _contacts.Add(contact.Name, contact);
                    _names.Add(DeviceAddress.AccountOf(contact.AccountDigest), contact.Name);
                }
            }
            catch (ProtocolException ex)
            {
                await _messaging.DisposeAsync().ConfigureAwait(false);
                throw new InvalidOperationException(ex.Message, ex);
            }
        }

        // ---------- Helpers ----------
        private byte[] SealLinkResponse(byte[] secret, PublicIdentity device, byte[] payload)
        {
            byte[] key = Kdf.Hkdf(secret, null, _suite.Label("device-link-key"), Kdf.KeySize);
            byte[] response = _suite.Cipher.Encrypt(key, _suite.Label("device-link"), payload, device.Digest);
            CryptoHelpers.SecureClear(key);
            CryptoHelpers.SecureClear(payload);
            return response;
        }

        private byte[] OpenLinkResponse(byte[] secret, PublicIdentity device, byte[] data)
        {
            byte[] key = Kdf.Hkdf(secret, null, _suite.Label("device-link-key"), Kdf.KeySize);
            byte[] payload = _suite.Cipher.Decrypt(key, _suite.Label("device-link"), data, device.Digest);
            CryptoHelpers.SecureClear(key);
            return payload;
        }

        private long Now()
        {
            return _options.Clock().ToUnixTimeMilliseconds();
        }

        private static T Required<T>(T? value, string name)
            where T : class
        {
            return value ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.");
        }

        /// <summary>Passes on a failure of an inner call. Its message starts with the name of an operation, and the outer call adds its own.</summary>
        private static T Unwrap<T>(CryptoResult<T> result)
        {
            const string Separator = " failed: ";
            if (result.IsSuccess)
            {
                return result.Value;
            }

            int start = result.Error.IndexOf(Separator, StringComparison.Ordinal);
            throw new ProtocolException(result.ErrorCode, start < 0 ? result.Error : result.Error[(start + Separator.Length)..]);
        }

        /// <summary>
        /// Runs a function that only reads. It sees the state after the latest complete operation, and does not wait for the storage.
        /// </summary>
        private CryptoResult<T> Read<T>(string operation, Func<T> action)
        {
            lock (_lock)
            {
                _gate.ThrowIfClosed();
                return Guarded.Run(operation, action);
            }
        }

        /// <summary>The account of the local user as this device knows it. Immutable.</summary>
        private sealed record OwnAccount(uint DeviceId, Contact Account, byte[]? PrivateKey)
        {
            public DeviceList Devices => Account.Devices!;

            public bool IsRemoved => Devices.FindIdentity(DeviceId) == null;

            /// <summary>Returns copies, because disposing the pair wipes both keys.</summary>
            public AsymmetricKeyPair GetKeyPair()
            {
                return new AsymmetricKeyPair([.. Devices.AccountKey], [.. PrivateKey!]);
            }

            public byte[] Serialize(SuiteContext suite)
            {
                using WireWriter writer = new();
                suite.WriteHeader(writer);
                return writer.UInt32(DeviceId).Vector(Account.Serialize(suite)).Optional(PrivateKey).ToArray();
            }

            public static OwnAccount Deserialize(SuiteContext suite, byte[] data)
            {
                WireReader reader = new(data);
                suite.ReadHeader(reader);
                OwnAccount account = new(reader.UInt32(), Contact.Deserialize(suite, reader.Vector()), reader.Optional());
                reader.End();
                return account;
            }
        }
    }
}
#endif
