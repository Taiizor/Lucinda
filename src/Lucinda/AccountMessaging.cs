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
    /// The server stores the device list of every account and the pre-keys of every device. A new list also travels in the messages, and the recipients show which one they have, so the server
    /// cannot hide that a device was removed.
    /// </para>
    /// <para>All members are thread-safe. A state change is stored before a method returns.</para>
    /// </remarks>
    public sealed partial class AccountMessaging : IDisposable, IAsyncDisposable
    {
        private const string AccountRecord = "account";
        private const string ContactRecord = "contact";
        private const string NamelessRecord = "nameless";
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

        /// <summary>
        /// The accounts that only a removed device has given a name, by <see cref="DeviceAddress.AccountOf"/>. Their sessions go on as soon as the server or the user confirms the name.
        /// </summary>
        private readonly Dictionary<string, Contact> _nameless = new(StringComparer.Ordinal);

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
                    return _own != null && !IsRemovedFrom(_own);
                }
            }
        }

        /// <summary>
        /// Gets a value indicating whether this device does not belong to its account any more: another one has removed it, or the account was restored from a backup without it. It cannot send or receive
        /// any more. To use the account again, it needs an empty storage and a new link.
        /// </summary>
        public bool IsRemoved
        {
            get
            {
                lock (_lock)
                {
                    return _own != null && IsRemovedFrom(_own);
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
                    return _own?.PrivateKey != null && !IsRemovedFrom(_own);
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
        /// <see cref="SenderCertificateIssuer.Issue(string, DeviceList, NameClaim, byte[], TimeSpan)"/>. Recipients refuse a device whose list is older than the certificate. So get the list from the
        /// server together with the certificate, and pass it to <see cref="SetDevices(string?, DeviceList)"/>.
        /// </summary>
        public SenderCertificate? SenderCertificate
        {
            get => _messaging.SenderCertificate;
            set => _messaging.SenderCertificate = value;
        }

        /// <summary>Gets the sessions between the devices, so that tests can send unusual messages.</summary>
        internal SecureMessaging Messaging => _messaging;

        /// <summary>Gets a copy of the key of the account, so that tests can sign unusual lists.</summary>
        internal AsymmetricKeyPair GetAccountKey()
        {
            lock (_lock)
            {
                return RequireManager().GetKeyPair();
            }
        }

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
        /// Adds a device to the account. Upload <see cref="GetDeviceList"/> afterwards, and call <see cref="UpdateGroup"/> for all groups, so that the new device gets their messages. When the result
        /// gets lost, the method can be called again.
        /// </summary>
        /// <param name="linkRequest">The request, which has to come directly from the screen of the new device.</param>
        /// <param name="canManageDevices">
        /// Whether the new device gets the key of the account as well. Then two devices can change the list. When they do it at the same time, there are two lists, and both changes count. As soon as
        /// one of the devices gets the other list, from the server or with a message, it combines them. Whoever steals and unlocks a device with this key can do everything that the user can, also after
        /// <see cref="RemoveDevice"/>. So only choose it for devices that are protected as well as the first one.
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
        /// <remarks>
        /// The device itself cannot come back. But somebody who has the key of the account can sign a new list. Only a new account locks that person out. This concerns the first
        /// device, the ones that were added with that key, and whoever can open a backup. When this device knows a contact only from the removed one, it forgets the name, because a
        /// thief could have invented it. Messages from this contact then fail with <see cref="CryptoErrorCode.UnknownSender"/> until <see cref="SetDevices(string?, DeviceList)"/> confirms the
        /// name. To prevent that, call it for all contacts with the lists from the server first.
        /// </remarks>
        /// <param name="deviceId">The number of the device.</param>
        /// <returns><c>true</c>, or <c>false</c> when there is no such device.</returns>
        public CryptoResult<bool> RemoveDevice(uint deviceId)
        {
            return _gate.Run("Removing the device", () => RemoveDeviceCore(deviceId));
        }

        /// <summary>
        /// Gets the signed list of the own devices for the server. Upload it after every change. Before this device adds or removes another one, give it the latest list from the server with
        /// <see cref="SetDevices(string?, DeviceList)"/>, so that it knows what other devices have changed.
        /// </summary>
        /// <returns>The list.</returns>
        public CryptoResult<DeviceList> GetDeviceList()
        {
            return Read("Reading the device list", () => RequireAccount().List);
        }

        /// <summary>
        /// Claims a name for the account. Upload the result when the user registers. It shows that the account really belongs to the user, see <see cref="NameClaim"/>.
        /// </summary>
        /// <param name="userId">The name under which others will find the account.</param>
        /// <returns>The signed claim, or a failure when this device does not have the key of the account.</returns>
        public CryptoResult<NameClaim> ClaimName(string userId)
        {
            return Read("Claiming the name", () =>
            {
                OwnAccount own = RequireManager();
                return NameClaim.Create(_suite, userId, own.Account.AccountDigest, own.PrivateKey!, _options.Clock());
            });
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
        /// given the list of somebody else. When the contact has claimed the name, use <see cref="SetDevices(string, DeviceList, NameClaim)"/>.
        /// </summary>
        /// <param name="contact">The name of the contact, or <c>null</c> for the devices of the local user.</param>
        /// <param name="devices">The device list from the server.</param>
        /// <returns>
        /// <c>true</c> when the devices have changed, <c>false</c> when the list was known or is older, or a failure with <see cref="CryptoErrorCode.IdentityChanged"/>
        /// when it belongs to another account. After <c>true</c>, call <see cref="UpdateGroup"/> for the common groups. When these are the own devices and
        /// <see cref="CanManageDevices"/> is set, also upload <see cref="GetDeviceList"/>: if both lists contain something that the other one lacks, this device has combined them.
        /// </returns>
        public CryptoResult<bool> SetDevices(string? contact, DeviceList devices)
        {
            return _gate.Run("Setting the devices", () => SetDevicesCore(contact, devices));
        }

        /// <summary>
        /// Adds a contact, or updates its devices, like <see cref="SetDevices(string?, DeviceList)"/>. It also makes sure that the owner of the account goes by this name.
        /// Otherwise a contact could give the device list of somebody else as the own one.
        /// </summary>
        /// <param name="contact">The name of the contact. It has to be the one that the contact has claimed.</param>
        /// <param name="devices">The device list from the server.</param>
        /// <param name="claim">The result of <see cref="ClaimName"/> from the server.</param>
        /// <returns>The same as <see cref="SetDevices(string?, DeviceList)"/>, or a failure when the claim does not fit.</returns>
        public CryptoResult<bool> SetDevices(string contact, DeviceList devices, NameClaim claim)
        {
            return _gate.Run("Setting the devices", () => SetDevicesCore(contact, devices, claim));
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

        /// <summary>
        /// Lists the devices that need a new session before they can get messages: new ones, and those that have not answered for <see cref="SecureMessagingOptions.StaleSessionLifetime"/>. Call
        /// <see cref="InitializeSession"/> for each of them before sending.
        /// </summary>
        /// <param name="contact">The name of the contact, or <c>null</c> for the other devices of the local user.</param>
        /// <returns>The devices. The server has a bundle for each of them.</returns>
        public CryptoResult<IReadOnlyList<AccountDevice>> GetDevicesWithoutSession(string? contact)
        {
            return Read<IReadOnlyList<AccountDevice>>("Reading the devices", () =>
                [.. OtherDevices(contact).Where(device => !CanSendTo(device.Address, contact)).Select(device => new AccountDevice(contact, device.DeviceId))]);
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
                return contact != null && _contacts.TryGetValue(contact, out Contact? record) && Counts(record);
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
        /// <returns><c>true</c>, or a failure when the numbers differ. Afterwards call <see cref="UpdateGroup"/> for the common groups: the old account must not get anything any more.</returns>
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
        /// The message, or a failure. <see cref="CryptoErrorCode.UnknownSender"/> means that the account is unknown, and that its certificate is missing or newer than the device list in the message:
        /// use <see cref="IdentifySender"/>, pass the list of the server to <see cref="SetDevices(string?, DeviceList)"/>, and receive the message again. After
        /// <see cref="CryptoErrorCode.UnknownDevice"/>, get the lists of the contact and of the own account from the server and try it again as well: the device could be new.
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
                AccountContent content = AccountContent.Read(data);
                DeviceList[] lists = [.. content.SenderLists.Select(list => list.Verify(_suite))];
                if (address != null)
                {
                    (Contact? known, Contact sender, uint senderId) = UpdateSender(address, content, _nameless.GetValueOrDefault(DeviceAddress.Parse(address)?.Account ?? string.Empty));
                    return known == null
                        ? new AccountSender(null, null, sender.Account!.Newest)
                        : new AccountSender(new AccountDevice(sender.Name.Length == 0 ? null : sender.Name, senderId), null, lists.FirstOrDefault());
                }

                (Contact? account, AccountDevices devices, uint deviceId) = FindSender(initiator!, content);
                (string? certifiedName, bool isOutdated) = ReadCertificate(initiator!, devices);
                return account == null
                    ? new AccountSender(null, certifiedName, isOutdated ? null : devices.Newest)
                    : new AccountSender(new AccountDevice(account.Name.Length == 0 ? null : account.Name, deviceId), certifiedName, lists.FirstOrDefault());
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
        /// <returns>
        /// <c>true</c> when the members have changed, or a failure when a contact is unknown, or its devices are. Devices that were removed from a known account leave the group in this case as well.
        /// </returns>
        public CryptoResult<bool> UpdateGroup(GroupSession group, IEnumerable<string> contacts)
        {
            return Read("Updating the group", () =>
            {
                RequireOwnGroup(group);
                HashSet<string> wanted = [];
                ProtocolException? unknown = null;
                foreach (string? contact in Required(contacts, nameof(contacts)).Append(null).ToArray())
                {
                    try
                    {
                        wanted.UnionWith(OtherDevices(contact).Select(device => device.Address));
                    }
                    catch (ProtocolException ex) when (contact != null)
                    {
                        unknown ??= ex;
                    }
                }

                // A participant that nobody knows could belong to the unknown contact.
                string[] removed = [.. group.GetParticipants().Where(participant => !wanted.Contains(participant) && (unknown == null || FindAccount(DeviceAddress.Parse(participant)?.Account ?? string.Empty) != null))];
                string[] added = [.. wanted.Where(participant => !group.HasParticipant(participant))];
                Array.ForEach(removed, participant => group.RemoveParticipant(participant));
                if (unknown != null)
                {
                    throw unknown;
                }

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
                DeviceEntry.GetDeviceId(identity.Digest),
                Contact.Create(_suite, string.Empty, [DeviceList.Create(_suite, key, identity, Now())]),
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

            if (own.Account.Account!.WasRemoved(identity.Digest))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The device was removed from the account before. It needs an empty storage and a new link request.");
            }

            if (own.Account.FindDevice(identity.Digest) == null)
            {
                // The change stays marked, so the application hears of it once more, and does not forget the groups.
                own = own with { Account = SignDevices(own, [.. own.Account.Devices, new DeviceEntry(identity.Digest)]) };
                await CommitOwn(own).ConfigureAwait(false);
                await Clean(own.Account).ConfigureAwait(false);
            }

            using WireWriter payload = new();
            WriteAccount(payload, own, canManageDevices ? own.PrivateKey : null);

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
            (Contact account, byte[]? privateKey, Contact[] contacts) = ReadAccount(payload);
            payload.End();
            uint deviceId = account.FindDevice(identity.Digest)
                ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The device list does not contain this device.");
            foreach (Contact contact in contacts)
            {
                await CommitContact(contact).ConfigureAwait(false);
            }

            await CommitOwn(new OwnAccount(deviceId, account, privateKey)).ConfigureAwait(false);
            CryptoHelpers.SecureClear(LinkSecret);
            LinkSecret = null;
            return true;
        }

        /// <summary>Writes what another device of the same user needs to know about the account and the contacts.</summary>
        private void WriteAccount(WireWriter writer, OwnAccount own, byte[]? privateKey)
        {
            writer.Vector(ForTransfer(own.Account).Serialize(_suite)).Optional(privateKey).UInt32((uint)_contacts.Count);
            foreach (Contact contact in _contacts.Values)
            {
                writer.Vector(ForTransfer(contact).Serialize(_suite));
            }
        }

        private (Contact Account, byte[]? PrivateKey, Contact[] Contacts) ReadAccount(WireReader reader)
        {
            Contact account = ReadContact(reader);
            byte[]? privateKey = reader.Optional();
            Contact[] contacts = new Contact[reader.Count(4)];
            for (int i = 0; i < contacts.Length; i++)
            {
                contacts[i] = ReadContact(reader);
            }

            return account.Name.Length == 0 && account.Account != null
                ? (account, privateKey, contacts)
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The account has no device list.");
        }

        private Contact ReadContact(WireReader reader)
        {
            Contact contact = Contact.Deserialize(_suite, reader.Vector());
            return contact.Account == null || contact.Account.Lists.All(list => CryptoHelpers.ConstantTimeEquals(list.Verify(_suite).GetAccountDigest(_suite), contact.AccountDigest))
                ? contact
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The device list of a contact belongs to another account.");
        }

        /// <summary>
        /// Leaves out what only concerns the sessions of this device. Comparisons of the safety number count on the other device as well. One that a third device has reported
        /// is still tied to it there.
        /// </summary>
        private Contact ForTransfer(Contact contact)
        {
            return contact with { IsVerified = Counts(contact), HasNewDevices = false, Knowledge = new Dictionary<uint, DeviceKnowledge>() };
        }

        /// <summary>Signs the next version of the own device list. It also contains what other devices with the key of the account have changed.</summary>
        private Contact SignDevices(OwnAccount own, IReadOnlyCollection<DeviceEntry> devices)
        {
            using AsymmetricKeyPair key = own.GetKeyPair();
            return own.Account.WithDevices(own.Account.Account!.Sign(_suite, key, Now(), devices));
        }

        private async ValueTask<bool> RemoveDeviceCore(uint deviceId)
        {
            OwnAccount own = RequireManager();
            if (deviceId == own.DeviceId)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "A device cannot remove itself.");
            }

            if (own.Account.FindIdentity(deviceId) != null)
            {
                Contact next = SignDevices(own, [.. own.Account.Devices.Where(entry => entry.DeviceId != deviceId)]);
                await CommitOwn(own with { Account = next }).ConfigureAwait(false);
            }
            else if (!own.Account.HasNewDevices)
            {
                return false;
            }

            await CompleteChange(_own!.Account).ConfigureAwait(false);
            return true;
        }

        private ValueTask<bool> SetDevicesCore(string contact, DeviceList devices, NameClaim claim)
        {
            byte[] digest = Required(devices, nameof(devices)).Verify(_suite).GetAccountDigest(_suite);
            Required(claim, nameof(claim)).Verify(_suite, Guarded.RequireName(contact, nameof(contact)), digest, devices.AccountKey);
            return SetDevicesCore(contact, devices);
        }

        private async ValueTask<bool> SetDevicesCore(string? contact, DeviceList devices)
        {
            // A device that does not belong to the account any more can still find out what has happened.
            OwnAccount own = contact == null ? _own ?? RequireAccount() : RequireAccount();
            Required(devices, nameof(devices)).Verify(_suite);
            if (contact == null)
            {
                return await TakeDevices(own.Account, own.Account.WithDevices([RequireOwnList(devices, own)])).ConfigureAwait(false);
            }

            // The application has the name and the account from the server or from the user. It does not matter any more who has reported them first.
            Contact? previous = _contacts.GetValueOrDefault(Guarded.RequireName(contact, nameof(contact)));
            Contact next = await FindOrCreate(contact, [devices]).ConfigureAwait(false);
            return await TakeDevices(previous, next.ReportedBy == null ? next : next with { ReportedBy = null }).ConfigureAwait(false);
        }

        private DeviceList RequireOwnList(DeviceList devices, OwnAccount own)
        {
            return CryptoHelpers.ConstantTimeEquals(devices.Verify(_suite).GetAccountDigest(_suite), own.Account.AccountDigest)
                ? devices
                : throw new ProtocolException(CryptoErrorCode.IdentityChanged, "The device list belongs to another account.");
        }

        private async ValueTask<bool> InitializeSessionCore(string? contact, uint deviceId, PreKeyBundle bundle)
        {
            Contact account = RequireDevices(contact);
            byte[] identity = account.FindIdentity(deviceId)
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

            // The contact goes last, so the application can repeat this after an error.
            await ForgetSessions(record.AccountDigest, null).ConfigureAwait(false);
            if (_storage != null)
            {
                await _storage.Delete(ContactRecord, contact).ConfigureAwait(false);
            }

            lock (_lock)
            {
                _contacts.Remove(contact);
                _names.Remove(DeviceAddress.AccountOf(record.AccountDigest));
            }

            return true;
        }

        private async ValueTask<bool> VerifySafetyNumberCore(string contact, string safetyNumber)
        {
            Contact record = RequireContact(contact);
            RequireSafetyNumber(record.AccountDigest, safetyNumber);
            await CommitContact(record with { IsVerified = true, VerifiedBy = null, ReportedBy = null }).ConfigureAwait(false);
            return true;
        }

        private async ValueTask<bool> AcceptNewAccountCore(string contact, string safetyNumber)
        {
            Contact previous = RequireContact(contact);
            Contact next = Create(contact, [RequirePending(previous)]) with { IsVerified = true, HasNewDevices = true };
            RequireSafetyNumber(next.AccountDigest, safetyNumber);
            if (FindAccount(next.AccountDigest) is { } known)
            {
                throw KnownUnder(known.Name);
            }

            await ForgetSessions(previous.AccountDigest, null).ConfigureAwait(false);
            await CommitContact(next).ConfigureAwait(false);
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

            CopiedRecipient? copied = recipient == null ? null : new CopiedRecipient(contact!, recipient.AccountDigest, recipient.IsVerified && recipient.VerifiedBy == null);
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
                Contact? account = FindAccount(address.Account);
                if (account?.FindIdentity(address.DeviceId) == null)
                {
                    throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The group has a member that does not belong to the devices of a contact any more. Call UpdateGroup first.");
                }

                await SendTo(account.Name, address.DeviceId, AccountContentKind.GroupKey, null, key, messages, missing).ConfigureAwait(false);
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
            OwnAccount own = RequireAccount();
            Contact? introduced = null;
            Contact? account = null;
            Contact ownAccount = own.Account;
            List<(Contact Known, Contact Next)>? learned = null;
            CryptoResult<AccountMessage> received = await _messaging.ReceiveAccountContent(
                Required(message, nameof(message)),
                async (initiator, data) =>
                {
                    AccountContent content = AccountContent.Read(data);
                    learned = LearnDevices(content);
                    (introduced, uint deviceId) = await IdentifyDevice(initiator, content).ConfigureAwait(false);
                    return DeviceAddress.Create(introduced.AccountDigest, deviceId).ToString();
                },
                async (address, data) =>
                {
                    AccountContent content = AccountContent.Read(data);
                    learned ??= LearnDevices(content);
                    (Contact? before, Contact after, uint deviceId) = UpdateSender(address, content, introduced);
                    bool isOwn = after.Name.Length == 0;
                    ownAccount = (isOwn ? after : ownAccount).WithDevices([.. content.RecipientLists.Select(list => RequireOwnList(list, own))]);
                    after = isOwn ? ownAccount : after;
                    AccountDevice sender = new(isOwn ? null : after.Name, deviceId);

                    // The lists for the recipient could be the ones that remove the own device that has sent them.
                    byte[] identity = after.FindIdentity(deviceId) ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sending device was removed from the account.");
                    bool hasOwnNews = HasNews(ownAccount);
                    Func<AccountMessage> interpreted = await Interpret(sender, address, identity, content, before == null || (isOwn ? hasOwnNews : after.HasNewDevices), findGroup).ConfigureAwait(false);
                    Func<AccountMessage> complete = () => interpreted() with { OwnDevicesChanged = hasOwnNews };
                    if (store != null)
                    {
                        AccountMessage stored = complete();
                        await store(stored).ConfigureAwait(false);
                        complete = () => stored;
                    }

                    await Commit(after).ConfigureAwait(false);
                    if (!isOwn && !ReferenceEquals(ownAccount, own.Account))
                    {
                        await Commit(ownAccount).ConfigureAwait(false);
                    }

                    account = after;
                    return complete;
                }).ConfigureAwait(false);
            try
            {
                if (received.IsSuccess)
                {
                    await TakeDevices(account, account!).ConfigureAwait(false);
                    await TakeDevices(_own!.Account, _own.Account).ConfigureAwait(false);
                }
                else
                {
                    // The lists are signed, so they are right although the rest of the message was refused, for example because the group is unknown. The change stays marked, so the next message
                    // tells the application about it.
                    foreach ((Contact known, Contact next) in learned ?? [])
                    {
                        if (ReferenceEquals(FindAccount(known.AccountDigest), known))
                        {
                            await Commit(next).ConfigureAwait(false);
                            await Clean(next).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (ProtocolException)
            {
                // The message is decrypted, and its key is gone, so it must not get lost. The next message reports the change again, and repeats this.
            }

            return Unwrap(received);
        }

        /// <summary>Returns the known accounts that a message contains new device lists of, before and after it.</summary>
        private List<(Contact Known, Contact Next)> LearnDevices(AccountContent content)
        {
            List<(Contact Known, Contact Next)> learned = [];
            foreach (IReadOnlyList<DeviceList> lists in new[] { content.SenderLists, content.RecipientLists }.Where(lists => lists.Count > 0))
            {
                Contact? known = FindAccount(lists[0].GetAccountDigest(_suite));
                Contact? next = known?.WithDevices([.. lists.Select(list => list.Verify(_suite))]);
                if (known != null && !ReferenceEquals(known, next))
                {
                    learned.Add((known, next!));
                }
            }

            return learned;
        }

        // ---------- Receiving ----------

        /// <summary>
        /// Finds the account and the device of the sender of a first message. A new account is not stored here, but together with the message.
        /// </summary>
        private async ValueTask<(Contact Account, uint DeviceId)> IdentifyDevice(SealedIdentity initiator, AccountContent content)
        {
            (Contact? account, AccountDevices devices, uint deviceId) = FindSender(initiator, content);
            if (account != null)
            {
                return (account, deviceId);
            }

            (string? certifiedName, bool isOutdated) = ReadCertificate(initiator, devices);
            return certifiedName != null && !isOutdated
                ? (await FindOrCreate(certifiedName, devices.Lists).ConfigureAwait(false), deviceId)
                : throw new ProtocolException(
                    CryptoErrorCode.UnknownSender,
                    "The sender is unknown, or its device list is outdated. Choose a name with the help of IdentifySender, and pass it to SetDevices with the latest list from the server.");
        }

        /// <summary>
        /// Finds the account that has written a first message to the local one. The message itself names both. The identity of the device alone is no proof, because every
        /// account can claim it.
        /// </summary>
        /// <returns>The account, or <c>null</c> when only its devices are known, its devices, and the number of the sending one.</returns>
        private (Contact? Account, AccountDevices Devices, uint DeviceId) FindSender(SealedIdentity initiator, AccountContent content)
        {
            Contact? account;
            AccountDevices? devices;
            if (content.SenderLists.Count > 0)
            {
                byte[] digest = content.SenderLists[0].GetAccountDigest(_suite);
                DeviceList[] lists = [.. content.SenderLists.Select(list => list.Verify(_suite))];
                RequireBinding(content, digest);
                account = FindAccount(digest)?.WithDevices(lists);
                devices = account?.Account ?? AccountDevices.Create(lists);
            }
            else
            {
                bool IsSender(Contact candidate) => content.IsFor(_suite, candidate.AccountDigest, _own!.Account.AccountDigest);
                account = _contacts.Values.Append(_own!.Account).FirstOrDefault(IsSender);
                devices = (account ?? _nameless.Values.FirstOrDefault(IsSender))?.Account
                    ?? throw new ProtocolException(CryptoErrorCode.UnknownSender, "The sender is unknown and the message has no device list, or it was written to another account.");
            }

            uint deviceId = devices.FindDevice(initiator.Identity.Digest)
                ?? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sending device does not belong to the account, or not any more, or the newest device list is still unknown.");
            return (account, devices, deviceId);
        }

        private void RequireBinding(AccountContent content, byte[] senderAccount)
        {
            if (!content.IsFor(_suite, senderAccount, _own!.Account.AccountDigest))
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The message was written by another account, or to another one.");
            }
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
            RequireBinding(content, after.AccountDigest);
            if (content.SenderLists.Count > 0)
            {
                after = CryptoHelpers.ConstantTimeEquals(content.SenderLists[0].GetAccountDigest(_suite), after.AccountDigest)
                    ? after.WithDevices([.. content.SenderLists.Select(list => list.Verify(_suite))])
                    : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The device list belongs to another account.");
            }

            // There is no identity for the address yet when the session is new. Then the number comes from the list.
            byte[]? sender = _messaging.FindIdentity(address);
            if (after.FindIdentity(parsed.DeviceId) is not { } identity || (sender != null && !CryptoHelpers.ConstantTimeEquals(sender, identity)))
            {
                throw new ProtocolException(CryptoErrorCode.UnknownDevice, "The sending device does not belong to the account, or not any more, or the newest device list is still unknown.");
            }

            // The sender repeats its lists until this device shows that it knows the same. Then it gets the ones that it lacks. The own devices get them as the lists of the sender anyway.
            bool needsLists = content.SenderLists.Count > 0 && after.Name.Length > 0 && !CryptoHelpers.ConstantTimeEquals(AccountDevices.Create(content.SenderLists).Id, after.Account!.Id);
            return (before, after.WithKnowledge(parsed.DeviceId, new DeviceKnowledge(content.KnownState, needsLists)), parsed.DeviceId);
        }

        private async ValueTask<Func<AccountMessage>> Interpret(
            AccountDevice sender,
            string address,
            byte[] identity,
            AccountContent content,
            bool devicesChanged,
            Func<string, GroupSession?>? findGroup)
        {
            switch (content.Kind)
            {
                case AccountContentKind.Copy when sender.Contact != null:
                    throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "Only own devices can send copies.");

                case AccountContentKind.Copy:
                    (string? contact, bool isOther) = await RememberRecipient(content.Recipient, identity).ConfigureAwait(false);
                    return () => new AccountMessage(sender, content.Data, contact, null, devicesChanged) { SentToAnotherAccount = isOther };

                case AccountContentKind.GroupKey:
                    string groupId = GroupSession.ReadGroupId(_suite, content.Data);
                    GroupSession group = findGroup?.Invoke(groupId)
                        ?? throw new ProtocolException(CryptoErrorCode.NotAMember, $"The message contains a sender key for the unknown group '{groupId}'.");
                    if (!group.HasParticipant(address))
                    {
                        throw new ProtocolException(CryptoErrorCode.NotAMember, "The device of the sender does not belong to the group yet. Call UpdateGroup, and receive the message again.");
                    }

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
        /// <returns>What this device calls the contact, and whether it is another account than the one that this device knows under the name.</returns>
        private async ValueTask<(string? Contact, bool IsOther)> RememberRecipient(CopiedRecipient? recipient, byte[] reportedBy)
        {
            if (recipient == null)
            {
                return (null, false);
            }

            Contact? known = FindAccount(recipient.AccountDigest);
            if (known == null && _contacts.ContainsKey(recipient.Name))
            {
                return (recipient.Name, true);
            }

            if (known == null || (recipient.IsVerified && !Counts(known) && known.Name.Length > 0))
            {
                known ??= (FindNameless(recipient.AccountDigest) ?? new Contact(recipient.Name, recipient.AccountDigest, null)) with { Name = recipient.Name, ReportedBy = reportedBy };
                known = known with { IsVerified = recipient.IsVerified, VerifiedBy = recipient.IsVerified ? reportedBy : null };
                await CommitContact(known).ConfigureAwait(false);
            }

            return (known.Name.Length == 0 ? null : known.Name, false);
        }

        /// <summary>
        /// Tells whether the user has compared the safety number. A device that was removed from the account does not count any more, because a thief could have had it
        /// before.
        /// </summary>
        private bool Counts(Contact contact)
        {
            return contact.IsVerified && (contact.VerifiedBy == null || _own?.Account.FindDevice(contact.VerifiedBy) != null);
        }

        /// <summary>
        /// Returns the name that a server has certified for the account of a first message. The certificate also says which device list the server knew. An older list could be the one of a device that
        /// was removed since then, and wants to introduce itself to somebody who has never seen the account.
        /// </summary>
        private (string? Name, bool IsOutdated) ReadCertificate(SealedIdentity initiator, AccountDevices devices)
        {
            SenderCertificate? certificate = initiator.Certificate == null ? null : SenderCertificate.Read(initiator.Certificate);
            return certificate?.Certifies(_suite, devices.Newest.GetAccountDigest(_suite), _options.SenderCertificateKeys, _options.Clock()) != true
                ? (null, false)
                : (certificate.UserId, !devices.Newest.IsNewerThan(certificate.DeviceList.Start, certificate.DeviceList.Version) && (devices.Newest.Start, devices.Newest.Version) != certificate.DeviceList);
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
            foreach ((uint deviceId, _) in OtherDevices(contact).ToArray())
            {
                await SendTo(contact ?? string.Empty, deviceId, kind, copied, data, messages, missing).ConfigureAwait(false);
            }
        }

        private async ValueTask SendTo(
            string contact,
            uint deviceId,
            AccountContentKind kind,
            CopiedRecipient? copied,
            byte[] data,
            List<DeviceMessage> messages,
            List<AccountDevice> missing)
        {
            OwnAccount own = RequireAccount();
            Contact account = contact.Length == 0 ? own.Account : _contacts[contact];
            AccountDevice device = new(contact.Length == 0 ? null : contact, deviceId);
            string address = DeviceAddress.Create(account.AccountDigest, deviceId).ToString();
            if (!CanSendTo(address, contact))
            {
                missing.Add(device);
                return;
            }

            DeviceKnowledge? known = account.Knowledge.GetValueOrDefault(deviceId);
            bool needsLists = known?.NeedsLists == true;
            if (needsLists)
            {
                // Once is enough until the next message of the device shows that it still lacks something.
                account = account.WithKnowledge(deviceId, known! with { NeedsLists = false });
                await Commit(account).ConfigureAwait(false);
            }

            AccountContent content = new(
                AccountContent.Bind(_suite, own.Account.AccountDigest, account.AccountDigest),
                account.Account!.Id,
                CryptoHelpers.ConstantTimeEquals(known?.KnownState, own.Account.Account!.Id) ? [] : own.Account.Account.Lists,
                needsLists ? account.Account.Lists : [],
                kind,
                copied,
                data);
            messages.Add(new DeviceMessage(device, Unwrap(await _messaging.SendAccountContent(address, content.ToBytes()).ConfigureAwait(false))));
        }

        // ---------- State ----------
        private IEnumerable<(uint DeviceId, string Address)> OtherDevices(string? contact)
        {
            Contact account = RequireDevices(contact);
            return account.Devices
                .Where(entry => contact != null || entry.DeviceId != _own!.DeviceId)
                .Select(entry => (entry.DeviceId, DeviceAddress.Create(account.AccountDigest, entry.DeviceId).ToString()));
        }

        private Contact RequireDevices(string? contact)
        {
            OwnAccount own = RequireAccount();
            Contact account = contact == null ? own.Account : RequireContact(contact);
            return account.Account != null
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
            return IsRemovedFrom(own)
                ? throw new ProtocolException(CryptoErrorCode.UnknownDevice, "This device was removed from the account.")
                : own;
        }

        private bool IsRemovedFrom(OwnAccount own)
        {
            return _messaging.LocalIdentity is not { } identity || own.Account.FindDevice(identity.Digest) == null;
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

        /// <summary>Finds an account by its whole digest. An address contains only a part of it.</summary>
        private Contact? FindAccount(byte[] accountDigest)
        {
            Contact? account = FindAccount(DeviceAddress.AccountOf(accountDigest));
            return account == null || CryptoHelpers.ConstantTimeEquals(account.AccountDigest, accountDigest)
                ? account
                : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "Two accounts have the same address. That does not happen by chance.");
        }

        private static ProtocolException KnownUnder(string name)
        {
            return new ProtocolException(
                CryptoErrorCode.InvalidArgument,
                name.Length == 0 ? "This is the account of the local user." : $"The account is known as '{name}' already.");
        }

        /// <summary>
        /// Returns the contact with the new device list. A different account under the same name is recorded, and the operation fails.
        /// </summary>
        private async ValueTask<Contact> FindOrCreate(string name, IReadOnlyList<DeviceList> devices)
        {
            byte[] digest = devices[0].GetAccountDigest(_suite);
            Contact? sameAccount = FindAccount(digest);
            if (sameAccount != null)
            {
                return sameAccount.Name == name ? sameAccount.WithDevices(devices) : throw KnownUnder(sameAccount.Name);
            }

            if (_contacts.TryGetValue(name, out Contact? known))
            {
                await CommitContact(known with { Pending = devices[0] }).ConfigureAwait(false);
                throw new ProtocolException(CryptoErrorCode.IdentityChanged, "The contact has another account now. Compare the safety number before you accept it.");
            }

            return Create(name, devices);
        }

        private Contact Create(string name, IReadOnlyList<DeviceList> devices)
        {
            return FindNameless(devices[0].GetAccountDigest(_suite)) is { } known ? (known with { Name = name }).WithDevices(devices) : Contact.Create(_suite, name, devices);
        }

        private Contact? FindNameless(byte[] accountDigest)
        {
            Contact? account = _nameless.GetValueOrDefault(DeviceAddress.AccountOf(accountDigest));
            return CryptoHelpers.ConstantTimeEquals(account?.AccountDigest, accountDigest) ? account : null;
        }

        /// <summary>Stores new devices, and does what follows from the change.</summary>
        /// <returns><c>false</c> when nothing has changed, and nothing was left to do from an earlier change.</returns>
        private async ValueTask<bool> TakeDevices(Contact? before, Contact after)
        {
            if (!ReferenceEquals(before, after))
            {
                await Commit(after).ConfigureAwait(false);
            }

            if (!HasNews(after))
            {
                return before == null;
            }

            await CompleteChange(after).ConfigureAwait(false);
            return true;
        }

        /// <summary>Tells whether the devices have changed, or this device has to sign a new list of the own account.</summary>
        private bool HasNews(Contact contact)
        {
            return contact.HasNewDevices || HasToSign(contact);
        }

        /// <summary>Tells whether this device has to combine the lists of the own account.</summary>
        private bool HasToSign(Contact contact)
        {
            return contact.Name.Length == 0 && contact.Account!.CanBeCombined && _own?.PrivateKey != null && !IsRemovedFrom(_own with { Account = contact });
        }

        /// <summary>
        /// Deletes what belongs to devices that are gone, and combines two lists of the own account. Until this is complete, the contact stays marked, so the next call or message repeats it after
        /// an error or a crash, and the application learns about the change again.
        /// </summary>
        private async ValueTask CompleteChange(Contact contact)
        {
            await Clean(contact).ConfigureAwait(false);
            if (HasToSign(contact))
            {
                // Another device with the key of the account has changed the list without knowing the last change of this one, or the other way round.
                contact = SignDevices(_own! with { Account = contact }, contact.Devices);
            }

            await Commit(contact with { HasNewDevices = false }).ConfigureAwait(false);
        }

        /// <summary>
        /// Deletes the sessions with devices that are gone. When these are own devices, it also forgets the names that only such a device has reported: a thief could have invented them.
        /// </summary>
        private async ValueTask Clean(Contact contact)
        {
            await ForgetSessions(contact.AccountDigest, contact).ConfigureAwait(false);
            if (contact.Name.Length == 0)
            {
                foreach (Contact reported in _contacts.Values.Where(other => other.ReportedBy != null && contact.FindDevice(other.ReportedBy) == null).ToArray())
                {
                    await ForgetName(reported).ConfigureAwait(false);
                }
            }
        }

        private async ValueTask ForgetName(Contact contact)
        {
            string account = DeviceAddress.AccountOf(contact.AccountDigest);
            Contact? nameless = _messaging.ListPeers().Any(peer => DeviceAddress.Parse(peer)?.Account == account) ? new(account, contact.AccountDigest, contact.Account) { Knowledge = contact.Knowledge } : null;
            if (_storage != null)
            {
                if (nameless != null)
                {
                    await _storage.Store(NamelessRecord, account, nameless.Serialize(_suite)).ConfigureAwait(false);
                }

                await _storage.Delete(ContactRecord, contact.Name).ConfigureAwait(false);
            }

            lock (_lock)
            {
                if (nameless != null)
                {
                    _nameless[account] = nameless;
                }

                _contacts.Remove(contact.Name);
                _names.Remove(account);
            }
        }

        /// <summary>
        /// Deletes the sessions with the devices that do not belong to an account any more, or with all when there is no contact any more.
        /// </summary>
        private async ValueTask ForgetSessions(byte[] accountDigest, Contact? contact)
        {
            string account = DeviceAddress.AccountOf(accountDigest);
            foreach (string peer in _messaging.ListPeers())
            {
                if (DeviceAddress.Parse(peer)?.Account == account && !IsDevice(peer, contact))
                {
                    Unwrap(await _messaging.ForgetPeerAsync(peer).ConfigureAwait(false));
                }
            }
        }

        private bool IsDevice(string peer, Contact? contact)
        {
            return _messaging.FindIdentity(peer) is { } identity && contact?.FindDevice(identity) != null;
        }

        private bool CanSendTo(string address, string? contact)
        {
            Contact account = string.IsNullOrEmpty(contact) ? _own!.Account : _contacts[contact];
            return _messaging.HasSession(address) && account.FindDevice(_messaging.FindIdentity(address)!) == DeviceAddress.Parse(address)!.Value.DeviceId;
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
            string account = DeviceAddress.AccountOf(contact.AccountDigest);
            if (_storage != null)
            {
                await _storage.Store(ContactRecord, contact.Name, contact.Serialize(_suite)).ConfigureAwait(false);
                if (_nameless.ContainsKey(account))
                {
                    await _storage.Delete(NamelessRecord, account).ConfigureAwait(false);
                }
            }

            lock (_lock)
            {
                _nameless.Remove(account);
                if (_contacts.TryGetValue(contact.Name, out Contact? previous))
                {
                    _names.Remove(DeviceAddress.AccountOf(previous.AccountDigest));
                }

                _contacts[contact.Name] = contact;
                _names[account] = contact.Name;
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
                    byte[] identity = _messaging.LocalIdentity?.Digest ?? throw new ProtocolException(CryptoErrorCode.StorageFailed, "The identity of the device is missing.");
                    _own = OwnAccount.Deserialize(_suite, account, DeviceEntry.GetDeviceId(identity));
                    CryptoHelpers.SecureClear(account);
                }

                await foreach (byte[] data in _storage.LoadAll(ContactRecord).ConfigureAwait(false))
                {
                    Contact contact = Contact.Deserialize(_suite, data);
                    _contacts[contact.Name] = contact;
                    _names[DeviceAddress.AccountOf(contact.AccountDigest)] = contact.Name;
                }

                await foreach (byte[] data in _storage.LoadAll(NamelessRecord).ConfigureAwait(false))
                {
                    Contact contact = Contact.Deserialize(_suite, data);
                    if (!_names.ContainsKey(contact.Name))
                    {
                        _nameless[contact.Name] = contact;
                    }
                }

                // A crash could have interrupted the deletion of sessions.
                foreach (string peer in _messaging.ListPeers())
                {
                    if (DeviceAddress.Parse(peer) is { } address && !IsDevice(peer, FindAccount(address.Account) ?? _nameless.GetValueOrDefault(address.Account)))
                    {
                        Unwrap(await _messaging.ForgetPeerAsync(peer).ConfigureAwait(false));
                    }
                }

                if (_own != null)
                {
                    await Clean(_own.Account).ConfigureAwait(false);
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
            public DeviceList List => Account.Account!.Newest;

            /// <summary>Returns copies, because disposing the pair wipes both keys.</summary>
            public AsymmetricKeyPair GetKeyPair()
            {
                return new AsymmetricKeyPair([.. List.AccountKey], [.. PrivateKey!]);
            }

            public byte[] Serialize(SuiteContext suite)
            {
                using WireWriter writer = new();
                suite.WriteHeader(writer);
                return writer.Vector(Account.Serialize(suite)).Optional(PrivateKey).ToArray();
            }

            public static OwnAccount Deserialize(SuiteContext suite, byte[] data, uint deviceId)
            {
                WireReader reader = new(data);
                suite.ReadHeader(reader);
                OwnAccount account = new(deviceId, Contact.Deserialize(suite, reader.Vector()), reader.Optional());
                reader.End();
                return account;
            }
        }
    }
}
#endif
