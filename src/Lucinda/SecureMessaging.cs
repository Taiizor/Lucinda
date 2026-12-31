// <copyright file="SecureMessaging.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.Ratchet;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Utilities;
using System.Text;

namespace Lucinda
{
    /// <summary>
    /// End-to-end encrypted conversations with forward secrecy and post-compromise security, against classical and
    /// quantum attackers. It implements the published Signal protocols: PQXDH to start a session, and the Triple Ratchet with
    /// encrypted headers for the messages.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The instance stands for one user on one device. The application transports bundles and messages, and tells who
    /// sent them. Compare <see cref="GetSafetyNumber"/> with the peer over another channel to detect an attacker who replaced a
    /// bundle.
    /// </para>
    /// <para>
    /// All members are thread-safe. A state change is stored before a method returns, and a method that fails changes nothing.
    /// The key of a received message is therefore gone when the method returns. An application that must not lose a message when it
    /// crashes at this moment uses <see cref="ReceiveData(string, byte[], Action{byte[]})"/>.
    /// </para>
    /// <para>
    /// The messages are not compatible with those of the Signal app, and the implementation has not been audited.
    /// </para>
    /// </remarks>
    /// <example>
    /// <code>
    /// using SecureMessaging alice = new();
    /// using SecureMessaging bob = new();
    /// alice.CreateIdentity();
    /// bob.CreateIdentity();
    ///
    /// alice.InitializeSession("bob", bob.CreatePreKeyBundle().Value);
    /// byte[] message = alice.SendMessage("bob", "Hello!").Value;
    /// string text = bob.ReceiveMessage("alice", message).Value;
    /// </code>
    /// </example>
    public sealed class SecureMessaging : IDisposable
    {
        private const string IdentityRecord = "identity";
        private const string PreKeyRecordName = "prekeys";
        private const string HandshakeRecordName = "handshakes";
        private const string PeerRecordName = "peer";
        private const byte HandshakeMessage = 1;
        private const byte RatchetMessage = 2;

        // How far the clock of a peer may be ahead, in milliseconds, before a jump back is taken for a correction.
        private const long MaxClockDifference = 60 * 60 * 1000;

        private readonly object _lock = new();
        private readonly SecureMessagingOptions _options;
        private readonly SuiteContext _suite;
        private readonly SealedStorage? _storage;
        private readonly Dictionary<string, PeerRecord> _peers = new(StringComparer.Ordinal);
        private IdentityKeys? _identity;
        private SenderCertificate? _certificate;
        private PreKeyStore _preKeys = new();
        private bool _running;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="SecureMessaging"/> class with default options.
        /// </summary>
        /// <exception cref="PlatformNotSupportedException">The platform has no ML-KEM or ML-DSA, and no provider is configured.</exception>
        public SecureMessaging()
            : this(new SecureMessagingOptions())
        {
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="SecureMessaging"/> class. When the options have a storage with
        /// content, the identity, the pre-keys and the sessions are loaded from it.
        /// </summary>
        /// <param name="options">The options. Later changes to them have no effect.</param>
        /// <exception cref="ArgumentException">An option has an invalid value.</exception>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        /// <exception cref="InvalidOperationException">The storage cannot be read, or the storage key is wrong.</exception>
        public SecureMessaging(SecureMessagingOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            _options = options.Clone();

            try
            {
                _suite = SuiteContext.Create(_options.Suite, _options.CryptoProvider);
                if (_options.SessionStorage != null)
                {
                    _storage = new SealedStorage(_options.SessionStorage, _suite.Cipher, _options.StorageKey!);
                    Load(_storage);
                }
            }
            catch (ProtocolException ex) when (ex.Code == CryptoErrorCode.AlgorithmUnavailable)
            {
                throw new PlatformNotSupportedException(ex.Message);
            }
            catch (ProtocolException ex)
            {
                throw new InvalidOperationException(ex.Message, ex);
            }
        }

        /// <summary>Gets a value indicating whether the local user has an identity.</summary>
        public bool HasIdentity
        {
            get
            {
                lock (_lock)
                {
                    return _identity != null;
                }
            }
        }

        /// <summary>
        /// Gets the number of one-time pre-keys that were created and have not been used yet.
        /// </summary>
        public int UnusedOneTimePreKeys
        {
            get
            {
                lock (_lock)
                {
                    return _preKeys.OneTimeCount;
                }
            }
        }

        /// <summary>
        /// Creates the long-term keys of the local user. This is done once; peers notice when the identity changes.
        /// </summary>
        /// <returns><c>true</c>, or a failure when there is an identity already.</returns>
        public CryptoResult<bool> CreateIdentity()
        {
            return Run("Creating the identity", () => SetIdentity(IdentityKeys.Generate(_suite)));
        }

        /// <summary>
        /// Exports the long-term keys for a backup or for another device. The result contains private keys in plain text.
        /// </summary>
        /// <returns>The serialized identity.</returns>
        public CryptoResult<byte[]> ExportIdentity()
        {
            return Run("Exporting the identity", () => RequireIdentity().Serialize(_suite));
        }

        /// <summary>
        /// Imports long-term keys that <see cref="ExportIdentity"/> returned.
        /// </summary>
        /// <param name="identity">The serialized identity.</param>
        /// <returns><c>true</c>, or a failure when there is an identity already.</returns>
        public CryptoResult<bool> ImportIdentity(byte[] identity)
        {
            return Run("Importing the identity", () => SetIdentity(IdentityKeys.Deserialize(_suite, Required(identity, nameof(identity)))));
        }

        /// <summary>
        /// Creates a pre-key bundle for one contact. Every call returns a new one-time pre-key, so call it once per contact.
        /// </summary>
        /// <returns>The bundle, which contains only public keys.</returns>
        public CryptoResult<PreKeyBundle> CreatePreKeyBundle()
        {
            return Run("Creating the pre-key bundle", () => CreatePreKeys(1).TakeBundle());
        }

        /// <summary>
        /// Creates pre-keys for a server, which gives a different bundle to every contact.
        /// </summary>
        /// <param name="oneTimePreKeyCount">The number of one-time pre-keys, or <c>null</c> for <see cref="SecureMessagingOptions.OneTimePreKeyCount"/>.</param>
        /// <returns>The publication, which contains only public keys.</returns>
        public CryptoResult<PreKeyPublication> CreatePreKeyPublication(int? oneTimePreKeyCount = null)
        {
            return Run("Creating the pre-key publication", () =>
            {
                int count = oneTimePreKeyCount ?? _options.OneTimePreKeyCount;
                return count >= 0 && count <= _options.MaxOneTimePreKeys
                    ? CreatePreKeys(count)
                    : throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The count must be between 0 and {_options.MaxOneTimePreKeys}.");
            });
        }

        /// <summary>
        /// Replaces the signed pre-key now. Normally this happens by itself after <see cref="SecureMessagingOptions.SignedPreKeyRotationInterval"/>.
        /// Publish a new bundle or publication afterwards.
        /// </summary>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> RotateSignedPreKey()
        {
            return Run("Rotating the signed pre-key", () =>
            {
                PreKeyStore next = _preKeys.Clone();
                Rotate(next, force: true);
                CommitPreKeys(next);
                return true;
            });
        }

        /// <summary>
        /// Starts a session with a peer. The peer does not have to be online: the first message contains everything that
        /// the peer needs. The new session is used for sending, unless the peer goes on writing in an earlier one.
        /// </summary>
        /// <param name="peerId">The name of the peer. It is only used locally.</param>
        /// <param name="bundle">A bundle of the peer that nobody else has used.</param>
        /// <returns>
        /// <c>true</c>, or a failure with <see cref="CryptoErrorCode.IdentityChanged"/> when the bundle has another identity than before.
        /// </returns>
        public CryptoResult<bool> InitializeSession(string peerId, PreKeyBundle bundle)
        {
            return Run("Starting the session", () =>
            {
                Guarded.RequireName(peerId, nameof(peerId));
                Required(bundle, nameof(bundle));
                IdentityKeys identity = RequireIdentity();

                (HandshakeSecrets secrets, HandshakeHeader header) = Pqxdh.Initiate(_suite, identity, bundle, _certificate?.ToBytes());
                PublicIdentity remote = PublicIdentity.FromKeys(_suite, bundle.AgreementKey, bundle.SigningKey);
                PeerRecord? record = CheckIdentity(peerId, remote);

                byte[] serializedHeader = header.ToBytes();
                long now = Now();
                Session session = new(
                    new SessionOrigin(header.GetId(), 0, 0),
                    TripleRatchet.CreateInitiator(_suite, secrets, bundle.SignedPreKey.AgreementKey),
                    serializedHeader,
                    now,
                    now);
                CommitPeer(WithSession(peerId, remote, record, session, null));
                return true;
            });
        }

        /// <summary>Encrypts a text message.</summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <param name="message">The text.</param>
        /// <returns>The message to transport.</returns>
        public CryptoResult<byte[]> SendMessage(string peerId, string message)
        {
            return message == null
                ? CryptoResult<byte[]>.Failure("The message cannot be null.", CryptoErrorCode.InvalidArgument)
                : SendMessage(peerId, Encoding.UTF8.GetBytes(message));
        }

        /// <summary>Encrypts a binary message.</summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <param name="data">The data.</param>
        /// <returns>The message to transport.</returns>
        public CryptoResult<byte[]> SendMessage(string peerId, byte[] data)
        {
            return Run("Encrypting the message", () => Send(peerId, ContentKind.Application, Required(data, nameof(data))));
        }

        /// <summary>
        /// Decrypts a text message. A first message from a new peer creates the session.
        /// </summary>
        /// <param name="peerId">The name of the peer who sent the message, as the transport reports it.</param>
        /// <param name="message">The received message.</param>
        /// <returns>The text.</returns>
        public CryptoResult<string> ReceiveMessage(string peerId, byte[] message)
        {
            return Run("Decrypting the message", () => Encoding.UTF8.GetString(Receive<byte[]>(peerId, message, static (_, content) => ReturnData(content))));
        }

        /// <summary>
        /// Decrypts a binary message. A first message from a new peer creates the session.
        /// </summary>
        /// <param name="peerId">The name of the peer who sent the message, as the transport reports it.</param>
        /// <param name="message">The received message.</param>
        /// <returns>The data.</returns>
        public CryptoResult<byte[]> ReceiveData(string peerId, byte[] message)
        {
            return Run("Decrypting the message", () => Receive<byte[]>(peerId, message, static (_, content) => ReturnData(content)));
        }

        /// <summary>
        /// Decrypts a binary message, and lets the application store the data before the key of the message is deleted. When the
        /// application crashes, it gets the message again: either <paramref name="store"/> has not run, or it runs a second time.
        /// </summary>
        /// <param name="peerId">The name of the peer who sent the message, as the transport reports it.</param>
        /// <param name="message">The received message.</param>
        /// <param name="store">
        /// Stores the data. When it throws, the method fails and the message can be received again. Calls to this instance fail while it
        /// runs, and calls from other threads wait for it, so it must not wait for them.
        /// </param>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> ReceiveData(string peerId, byte[] message, Action<byte[]> store)
        {
            return Run("Decrypting the message", () =>
            {
                Required(store, nameof(store));
                return Receive<bool>(peerId, message, (_, content) =>
                {
                    store(content.Require(ContentKind.Application).Data);
                    return () => true;
                });
            });
        }

        /// <summary>
        /// Gets or sets the certificate that goes, encrypted, into the first messages of new sessions. It tells recipients who do not know the
        /// local user yet how a server that they trust calls this user. It is not kept in the storage.
        /// </summary>
        public SenderCertificate? SenderCertificate
        {
            get
            {
                lock (_lock)
                {
                    return _certificate;
                }
            }

            set
            {
                lock (_lock)
                {
                    _certificate = value;
                }
            }
        }

        /// <summary>
        /// Decrypts a message when the transport does not know who sent it. Every message that this class creates can be sent this way,
        /// because it does not show its sender. The first message of a sender who is not known yet needs a <see cref="SenderCertificate"/>
        /// from a server in <see cref="SecureMessagingOptions.SenderCertificateKeys"/>. Without one the method fails with
        /// <see cref="CryptoErrorCode.UnknownSender"/>.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <param name="findGroup">
        /// Returns the group session for a group identifier, or <c>null</c> when there is none. It is needed when group members send their
        /// sender keys with <see cref="SendGroupKey"/>.
        /// </param>
        /// <returns>The sender and the data.</returns>
        public CryptoResult<SealedMessage> ReceiveSealed(byte[] message, Func<string, GroupSession?>? findGroup = null)
        {
            return Run("Decrypting the message", () => Receive<SealedMessage>(null, message, (peerId, content) =>
            {
                if (content.Kind != ContentKind.GroupKey)
                {
                    SealedMessage received = new(peerId, content.Require(ContentKind.Application).Data, null);
                    return () => received;
                }

                string groupId = GroupSession.ReadGroupId(_suite, content.Data);
                GroupSession group = findGroup?.Invoke(groupId)
                    ?? throw new ProtocolException(CryptoErrorCode.NotAMember, $"The message contains a sender key for the unknown group '{groupId}'.");
                Func<bool> add = group.PrepareDistribution(peerId, content.Data);
                return () =>
                {
                    add();
                    return new SealedMessage(peerId, [], groupId);
                };
            }));
        }

        /// <summary>Decrypts a message as <see cref="ReceiveSealed(byte[], Func{string, GroupSession?}?)"/> does, and lets the application store it before its key is deleted.</summary>
        /// <param name="message">The received message.</param>
        /// <param name="store">Stores the message. See <see cref="ReceiveData(string, byte[], Action{byte[]})"/> for the rules.</param>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> ReceiveSealed(byte[] message, Action<SealedMessage> store)
        {
            return Run("Decrypting the message", () =>
            {
                Required(store, nameof(store));
                return Receive<bool>(null, message, (peerId, content) =>
                {
                    store(new SealedMessage(peerId, content.Require(ContentKind.Application).Data, null));
                    return () => true;
                });
            });
        }

        /// <summary>
        /// Finds out who sent a message, without receiving it. The application can use this to choose a name for an unknown sender, and pass it
        /// to <see cref="ReceiveMessage"/> together with the message.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <returns>What is known about the sender.</returns>
        public CryptoResult<SealedSender> IdentifySender(byte[] message)
        {
            return Run("Identifying the sender", () =>
            {
                (HandshakeHeader? handshake, byte[] body) = Parse(message);
                (PeerRecord Record, Session Session)? known = FindSession(null, handshake, body);
                return known != null
                    ? new SealedSender(known.Value.Record.PeerId, null)
                    : handshake != null ? IdentifyInitiator(handshake) : throw NoSessionFor(null);
            });
        }

        /// <summary>
        /// Encrypts the sender key of a group for one member. The member passes the result to
        /// <see cref="ReceiveGroupKey(string, byte[], GroupSession)"/>. The peer has to
        /// be a member of <paramref name="group"/>, see <see cref="GroupSession.AddParticipant"/>.
        /// </summary>
        /// <param name="peerId">The name of the member.</param>
        /// <param name="group">The group session of the local user.</param>
        /// <returns>The message to transport.</returns>
        public CryptoResult<byte[]> SendGroupKey(string peerId, GroupSession group)
        {
            return Run("Encrypting the group key", () =>
            {
                if (!Required(group, nameof(group)).HasParticipant(peerId))
                {
                    throw new ProtocolException(CryptoErrorCode.NotAMember, "The peer is not a member of the group.");
                }

                CryptoResult<byte[]> key = group.CreateDistributionMessage();
                return key.IsSuccess
                    ? Send(peerId, ContentKind.GroupKey, key.Value)
                    : throw new ProtocolException(key.ErrorCode, key.Error);
            });
        }

        /// <summary>
        /// Decrypts a sender key that a member sent with <see cref="SendGroupKey"/>, and adds it to the group. The key is only
        /// accepted when the peer is a member of <paramref name="group"/>, and uses the same group and its own name.
        /// </summary>
        /// <param name="peerId">The name of the member, which has to be its participant ID in the group.</param>
        /// <param name="message">The received message.</param>
        /// <param name="group">The group session of the local user.</param>
        /// <returns>
        /// <c>true</c>, or a failure. After a failure with <see cref="CryptoErrorCode.OutdatedKey"/> the message is not used up, see
        /// <see cref="IGroupSession.ProcessDistributionMessage"/>.
        /// </returns>
        public CryptoResult<bool> ReceiveGroupKey(string peerId, byte[] message, GroupSession group)
        {
            return Run("Decrypting the group key", () =>
            {
                Required(group, nameof(group));
                return Receive(peerId, message, (_, content) => group.PrepareDistribution(peerId, content.Require(ContentKind.GroupKey).Data));
            });
        }

        /// <summary>
        /// Decrypts a sender key like <see cref="ReceiveGroupKey(string, byte[], GroupSession)"/>, and lets the application store the group before
        /// the key of the message is deleted. Otherwise a crash between the two could lose the sender key.
        /// </summary>
        /// <param name="peerId">The name of the member, which has to be its participant ID in the group.</param>
        /// <param name="message">The received message.</param>
        /// <param name="group">The group session of the local user.</param>
        /// <param name="storeGroup">
        /// Stores the group, for example with <see cref="GroupSession.ExportState"/>. When it throws, the method fails and the message can be
        /// received again. The group keeps the sender key in this case. Calls to this instance fail while it runs, and
        /// calls from other threads wait for it, so it must not wait for them.
        /// </param>
        /// <returns><c>true</c>, or a failure.</returns>
        public CryptoResult<bool> ReceiveGroupKey(string peerId, byte[] message, GroupSession group, Action storeGroup)
        {
            return Run("Decrypting the group key", () =>
            {
                Required(group, nameof(group));
                Required(storeGroup, nameof(storeGroup));
                return Receive<bool>(peerId, message, (_, content) =>
                {
                    bool result = group.PrepareDistribution(peerId, content.Require(ContentKind.GroupKey).Data)();
                    storeGroup();
                    return () => result;
                });
            });
        }

        /// <summary>Checks whether there is a session with a peer.</summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns><c>true</c> when messages can be sent to the peer.</returns>
        public bool HasSession(string peerId)
        {
            lock (_lock)
            {
                return peerId != null && _peers.TryGetValue(peerId, out PeerRecord? record) && record.Sessions.Count > 0;
            }
        }

        /// <summary>Gets details of the session with a peer.</summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns>The details, or a failure when there is no session.</returns>
        public CryptoResult<SessionInfo> GetSessionInfo(string peerId)
        {
            return Run("Reading the session", () =>
            {
                PeerRecord record = RequirePeer(peerId);
                Session session = RequireSession(record);
                return new SessionInfo(
                    _suite.Id,
                    session.PendingHandshake == null,
                    (int)session.Ratchet.PostQuantumEpoch,
                    record.Sessions.Count,
                    DateTimeOffset.FromUnixTimeSeconds(session.CreatedAt));
            });
        }

        /// <summary>Lists the peers that are known.</summary>
        /// <returns>The names of the peers.</returns>
        public IReadOnlyList<string> ListPeers()
        {
            lock (_lock)
            {
                return [.. _peers.Keys];
            }
        }

        /// <summary>
        /// Deletes all sessions with a peer. The identity of the peer is remembered.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns><c>true</c> when there was a session.</returns>
        public CryptoResult<bool> DeleteSession(string peerId)
        {
            return Run("Deleting the session", () =>
            {
                if (!_peers.TryGetValue(Guarded.RequireName(peerId, nameof(peerId)), out PeerRecord? record) || record.Sessions.Count == 0)
                {
                    return false;
                }

                CommitPeer(record with { Sessions = [] });
                return true;
            });
        }

        /// <summary>
        /// Deletes all sessions with a peer and forgets its identity. The next identity that uses the name is trusted.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns><c>true</c> when the peer was known.</returns>
        public CryptoResult<bool> ForgetPeer(string peerId)
        {
            return Run("Forgetting the peer", () =>
            {
                if (!_peers.TryGetValue(Guarded.RequireName(peerId, nameof(peerId)), out PeerRecord? record))
                {
                    return false;
                }

                _storage?.Delete(PeerRecordName, peerId);
                _peers.Remove(peerId);
                WipeSessions(record, null);
                return true;
            });
        }

        /// <summary>
        /// Gets the number that the local user and the peer compare over another channel, for example by reading it aloud. It has
        /// 60 digits and is the same on both sides, unless an attacker replaced a key.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns>The safety number.</returns>
        public CryptoResult<string> GetSafetyNumber(string peerId)
        {
            return Run("Computing the safety number", () => SafetyNumber.Compute(RequireIdentity().Public.Digest, RequirePeer(peerId).Identity));
        }

        /// <summary>
        /// Remembers that the user has compared the safety number.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <param name="safetyNumber">The number that the peer sees, for example from a scanned code.</param>
        /// <returns><c>true</c>, or a failure when the number does not match.</returns>
        public CryptoResult<bool> VerifySafetyNumber(string peerId, string safetyNumber)
        {
            return Run("Verifying the safety number", () =>
            {
                PeerRecord record = RequirePeer(peerId);
                RequireSafetyNumber(record.Identity, Required(safetyNumber, nameof(safetyNumber)));
                CommitPeer(record with { IsVerified = true });
                return true;
            });
        }

        /// <summary>Checks whether the user has compared the safety number of a peer.</summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns><c>true</c> when the current identity of the peer was verified.</returns>
        public bool IsVerified(string peerId)
        {
            lock (_lock)
            {
                return peerId != null && _peers.TryGetValue(peerId, out PeerRecord? record) && record.IsVerified;
            }
        }

        /// <summary>
        /// Gets the safety number for the new identity that a peer presented, after a method failed with
        /// <see cref="CryptoErrorCode.IdentityChanged"/>.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <returns>The safety number that applies when the new identity is accepted.</returns>
        public CryptoResult<string> GetPendingSafetyNumber(string peerId)
        {
            return Run("Computing the safety number", () => SafetyNumber.Compute(RequireIdentity().Public.Digest, RequirePendingIdentity(RequirePeer(peerId))));
        }

        /// <summary>
        /// Accepts the new identity of a peer and deletes the sessions with the old one. Afterwards repeat the call that failed.
        /// </summary>
        /// <param name="peerId">The name of the peer.</param>
        /// <param name="safetyNumber">
        /// The number from <see cref="GetPendingSafetyNumber"/>. It makes sure that the identity did not change once more in the meantime.
        /// </param>
        /// <returns><c>true</c>, or a failure when the number does not match.</returns>
        public CryptoResult<bool> AcceptNewIdentity(string peerId, string safetyNumber)
        {
            return Run("Accepting the identity", () =>
            {
                PeerRecord record = RequirePeer(peerId);
                byte[] identity = RequirePendingIdentity(record);
                RequireSafetyNumber(identity, Required(safetyNumber, nameof(safetyNumber)));
                CommitPeer(new PeerRecord(peerId, identity, false, null, record.LastSentAt, 0, []));
                return true;
            });
        }

        /// <summary>
        /// Wipes the keys from memory. The content of the storage remains.
        /// </summary>
        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                {
                    return;
                }

                if (_running)
                {
                    throw new InvalidOperationException("The instance cannot be disposed by a function that it has called.");
                }

                _disposed = true;
                foreach (PeerRecord record in _peers.Values)
                {
                    WipeSessions(record, null);
                }

                _peers.Clear();
                _preKeys.WipeExcept(null);
                _identity?.Wipe();
                CryptoHelpers.SecureClear(_options.StorageKey);
            }
        }

        private static T Required<T>(T? value, string name)
            where T : class
        {
            return value == null || value is string { Length: 0 }
                ? throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.")
                : value;
        }

        private static void WipeSessions(PeerRecord old, PeerRecord? current)
        {
            foreach (Session session in old.Sessions)
            {
                // A session continues in the one with the same handshake.
                Session? successor = current?.Sessions.FirstOrDefault(candidate => ReferenceEquals(candidate.Origin, session.Origin));
                if (!ReferenceEquals(successor?.Ratchet, session.Ratchet))
                {
                    session.Ratchet.WipeExcept(successor?.Ratchet);
                }
            }
        }

        private static byte[] RequirePendingIdentity(PeerRecord record)
        {
            return record.PendingIdentity
                ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The peer has not presented a new identity.");
        }

        private static Session RequireSession(PeerRecord record)
        {
            return record.Sessions.Count > 0
                ? record.Sessions[0]
                : throw new ProtocolException(CryptoErrorCode.NoSession, "There is no session with the peer.");
        }

        private CryptoResult<T> Run<T>(string operation, Func<T> action)
        {
            lock (_lock)
            {
#if NET7_0_OR_GREATER
                ObjectDisposedException.ThrowIf(_disposed, this);
#else
                if (_disposed)
                {
                    throw new ObjectDisposedException(nameof(SecureMessaging));
                }
#endif
                // The lock lets the same thread in again, for example from a storage or a callback. The outer call would then overwrite the
                // changes of the inner one, and use keys that are wiped already.
                if (_running)
                {
                    return CryptoResult<T>.Failure(
                        $"{operation} failed: The instance is in use by the function that called this one.",
                        CryptoErrorCode.InvalidArgument);
                }

                _running = true;
                try
                {
                    return Guarded.Run(operation, action);
                }
                finally
                {
                    _running = false;
                }
            }
        }

        private long NowInMilliseconds()
        {
            return _options.Clock().ToUnixTimeMilliseconds();
        }

        private long Now()
        {
            return _options.Clock().ToUnixTimeSeconds();
        }

        private RatchetLimits Limits()
        {
            return new RatchetLimits(
                _options.MaxSkippedMessages,
                _options.MaxStoredMessageKeys,
                (long)_options.MessageKeyLifetime.TotalSeconds,
                Now());
        }

        private IdentityKeys RequireIdentity()
        {
            return _identity ?? throw new ProtocolException(CryptoErrorCode.NoIdentity, "Create or import an identity first.");
        }

        private PeerRecord RequirePeer(string peerId)
        {
            return _peers.TryGetValue(Guarded.RequireName(peerId, nameof(peerId)), out PeerRecord? record)
                ? record
                : throw new ProtocolException(CryptoErrorCode.NoSession, "The peer is unknown.");
        }

        private void RequireSafetyNumber(byte[] identity, string safetyNumber)
        {
            if (!SafetyNumber.AreEqual(SafetyNumber.Compute(RequireIdentity().Public.Digest, identity), safetyNumber))
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The safety number does not match.");
            }
        }

        private bool SetIdentity(IdentityKeys identity)
        {
            if (_identity != null)
            {
                identity.Wipe();
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "There is an identity already.");
            }

            _storage?.Store(IdentityRecord, string.Empty, identity.Serialize(_suite));
            _identity = identity;
            return true;
        }

        private void Load(SealedStorage storage)
        {
            byte[]? identity = storage.Load(IdentityRecord, string.Empty);
            if (identity != null)
            {
                _identity = IdentityKeys.Deserialize(_suite, identity);
                CryptoHelpers.SecureClear(identity);
            }

            byte[]? preKeys = storage.Load(PreKeyRecordName, string.Empty);
            if (preKeys != null)
            {
                WireReader reader = new(preKeys);
                _suite.ReadHeader(reader);
                _preKeys = PreKeyStore.Read(reader);
                reader.End();
                CryptoHelpers.SecureClear(preKeys);
            }

            byte[]? handshakes = storage.Load(HandshakeRecordName, string.Empty);
            if (handshakes != null)
            {
                WireReader reader = new(handshakes);
                _suite.ReadHeader(reader);
                _preKeys.ReadUsedHandshakes(reader);
                reader.End();
            }

            foreach (byte[] data in storage.LoadAll(PeerRecordName))
            {
                PeerRecord record = PeerRecord.Deserialize(_suite, data);
                _peers.Add(record.PeerId, record);
                CryptoHelpers.SecureClear(data);
            }

            CleanUp();
        }

        /// <summary>
        /// Deletes what expired while the application was not running, and completes a change that a crash interrupted: a session is
        /// stored before its pre-key is marked as used.
        /// </summary>
        private void CleanUp()
        {
            PreKeyStore preKeys = _preKeys.Clone();
            bool changed = preKeys.RemoveExpired(Now(), (long)_options.SignedPreKeyRetention.TotalSeconds);
            foreach (SessionOrigin origin in _peers.Values.SelectMany(record => record.Sessions).Select(session => session.Origin))
            {
                changed |= origin.SignedPreKeyId != 0 && preKeys.MarkUsed(origin.SignedPreKeyId, origin.OneTimePreKeyId, origin.HandshakeId);
            }

            if (changed)
            {
                CommitPreKeys(preKeys);
            }

            foreach (PeerRecord record in _peers.Values.ToArray())
            {
                PeerRecord tidy = Tidy(record);
                if (!ReferenceEquals(tidy, record))
                {
                    CommitPeer(tidy);
                }
            }
        }

        /// <summary>
        /// Drops earlier sessions that are too old or too many, and message keys that have expired in any session.
        /// </summary>
        private PeerRecord Tidy(PeerRecord record)
        {
            RatchetLimits limits = Limits();
            long oldest = limits.Now - (long)_options.StaleSessionLifetime.TotalSeconds;
            List<Session> sessions = [.. record.Sessions.Where((session, index) => index == 0 || session.LastUsedAt >= oldest)];
            while (sessions.Count > _options.MaxArchivedSessions + 1)
            {
                // A session that the peer never answered is worth less than one that works.
                int unanswered = sessions.FindLastIndex(session => session.PendingHandshake != null);
                sessions.RemoveAt(unanswered > 0 ? unanswered : sessions.Count - 1);
            }

            bool changed = sessions.Count != record.Sessions.Count;
            for (int i = 0; i < sessions.Count; i++)
            {
                if (sessions[i].Ratchet.NeedsPruning(limits))
                {
                    TripleRatchet ratchet = sessions[i].Ratchet.Clone();
                    ratchet.Prune(limits);
                    sessions[i] = sessions[i] with { Ratchet = ratchet };
                    changed = true;
                }
            }

            return changed ? record with { Sessions = sessions } : record;
        }

        private void Rotate(PreKeyStore store, bool force)
        {
            store.RotateSigned(
                _suite,
                RequireIdentity(),
                Now(),
                (long)_options.SignedPreKeyRotationInterval.TotalSeconds,
                force);
            store.RemoveExpired(Now(), (long)_options.SignedPreKeyRetention.TotalSeconds);
        }

        private PreKeyPublication CreatePreKeys(int count)
        {
            IdentityKeys identity = RequireIdentity();
            PreKeyStore next = _preKeys.Clone();
            Rotate(next, force: false);
            List<PublicPreKey> created = next.AddOneTime(_suite, identity, count, _options.MaxOneTimePreKeys, Now());
            CommitPreKeys(next);
            return new PreKeyPublication(
                _suite.Id,
                identity.AgreementPublic,
                identity.SigningPublic,
                next.StoreId,
                next.CurrentSigned!.Public,
                created);
        }

        private void CommitPreKeys(PreKeyStore next)
        {
            StorePreKeys(next);
            ApplyPreKeys(next);
        }

        private void CommitPeer(PeerRecord next)
        {
            _storage?.Store(PeerRecordName, next.PeerId, next.Serialize(_suite));
            ApplyPeer(next);
        }

        /// <summary>Stores both or none, as far as the storage permits.</summary>
        private void CommitPeerAndPreKeys(PeerRecord peer, PreKeyStore preKeys)
        {
            _storage?.Store(PeerRecordName, peer.PeerId, peer.Serialize(_suite));
            try
            {
                StorePreKeys(preKeys);
            }
            catch
            {
                if (_peers.TryGetValue(peer.PeerId, out PeerRecord? previous))
                {
                    _storage?.Store(PeerRecordName, peer.PeerId, previous.Serialize(_suite));
                }
                else
                {
                    _storage?.Delete(PeerRecordName, peer.PeerId);
                }

                throw;
            }

            ApplyPeer(peer);
            ApplyPreKeys(preKeys);
        }

        private void StorePreKeys(PreKeyStore next)
        {
            if (_storage == null)
            {
                return;
            }

            // The used handshakes go first. Without the keys that they belong to they do no harm.
            using WireWriter handshakes = new();
            _suite.WriteHeader(handshakes);
            next.WriteUsedHandshakes(handshakes);
            _storage.Store(HandshakeRecordName, string.Empty, handshakes.ToArray());
            if (!next.HasSameKeysAs(_preKeys))
            {
                using WireWriter keys = new();
                _suite.WriteHeader(keys);
                next.Write(keys);
                _storage.Store(PreKeyRecordName, string.Empty, keys.ToArray());
            }
        }

        private void ApplyPreKeys(PreKeyStore next)
        {
            PreKeyStore previous = _preKeys;
            _preKeys = next;
            previous.WipeExcept(next);
        }

        private void ApplyPeer(PeerRecord next)
        {
            _peers.TryGetValue(next.PeerId, out PeerRecord? previous);
            _peers[next.PeerId] = next;
            if (previous != null)
            {
                WipeSessions(previous, next);
            }
        }

        /// <summary>
        /// Trusts the first identity of a peer. When a different one shows up later, it is recorded and the operation fails.
        /// </summary>
        private PeerRecord? CheckIdentity(string peerId, PublicIdentity remote)
        {
            if (CryptoHelpers.ConstantTimeEquals(remote.Digest, RequireIdentity().Public.Digest))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The peer has the identity of the local user.");
            }

            if (!_peers.TryGetValue(peerId, out PeerRecord? record) || CryptoHelpers.ConstantTimeEquals(record.Identity, remote.Digest))
            {
                return record;
            }

            if (!CryptoHelpers.ConstantTimeEquals(record.PendingIdentity, remote.Digest))
            {
                CommitPeer(record with { PendingIdentity = remote.Digest });
            }

            throw new ProtocolException(
                CryptoErrorCode.IdentityChanged,
                "The identity of the peer has changed. Compare the safety number before you accept it.");
        }

        /// <summary>
        /// Adds a session. It comes first when the local user or the latest message of the peer started it. A session from a late message
        /// comes second.
        /// </summary>
        private PeerRecord WithSession(string peerId, PublicIdentity remote, PeerRecord? record, Session session, long? sentAt)
        {
            record ??= new PeerRecord(peerId, remote.Digest, false, null, 0, 0, []);
            bool isLate = sentAt != null && record.Sessions.Count > 0 && IsLate(record, sentAt.Value);
            Session[] sessions = isLate
                ? [record.Sessions[0], session, .. record.Sessions.Skip(1)]
                : [session, .. record.Sessions];
            return Tidy(record with
            {
                PendingIdentity = null,
                PeerSentAt = isLate ? record.PeerSentAt : sentAt ?? record.PeerSentAt,
                Sessions = sessions,
            });
        }

        /// <summary>
        /// Replaces a session by its state after a message of the peer. The session of the latest message is used for sending from now on. This
        /// compares times of the same clock, so a late message cannot bring back an old session, and the clocks do not have to agree.
        /// </summary>
        private PeerRecord WithReceived(PeerRecord record, Session session, Session next, long sentAt)
        {
            bool isLate = IsLate(record, sentAt);
            IEnumerable<Session> sessions = isLate
                ? record.Sessions.Select(other => ReferenceEquals(other, session) ? next : other)
                : record.Sessions.Where(other => !ReferenceEquals(other, session)).Prepend(next);
            return Tidy(record with { PeerSentAt = isLate ? record.PeerSentAt : sentAt, Sessions = [.. sessions] });
        }

        /// <summary>Tells whether the peer sent a message before its latest known one.</summary>
        private bool IsLate(PeerRecord record, long sentAt)
        {
            // When the latest known time is impossible and this one is not, the peer has corrected its clock.
            long limit = NowInMilliseconds() + MaxClockDifference;
            bool isCorrected = record.PeerSentAt > limit && sentAt <= limit;
            return !isCorrected && sentAt <= record.PeerSentAt;
        }

        private byte[] Send(string peerId, ContentKind kind, byte[] data)
        {
            PeerRecord record = RequirePeer(peerId);
            Session session = RequireSession(record);
            long now = Now();
            if (session.PendingHandshake != null && now - session.CreatedAt > (long)_options.StaleSessionLifetime.TotalSeconds)
            {
                throw new ProtocolException(CryptoErrorCode.NoSession, "The peer never answered in this session. Start a new one with a new bundle.");
            }

            TripleRatchet ratchet = session.Ratchet.Clone();
            try
            {
                RatchetLimits limits = Limits();
                long sentAt = Math.Max(NowInMilliseconds(), record.LastSentAt + 1);
                byte[] content = MessageContent.Encode(kind, sentAt, data);
                byte[] body = ratchet.Encrypt(content);
                ratchet.Prune(limits);
                CryptoHelpers.SecureClear(content);

                using WireWriter writer = new();
                _suite.WriteHeader(writer);
                if (session.PendingHandshake == null)
                {
                    writer.Byte(RatchetMessage);
                }
                else
                {
                    writer.Byte(HandshakeMessage).Raw(session.PendingHandshake);
                }

                byte[] message = writer.Raw(body).ToArray();
                Session next = session with { Ratchet = ratchet, LastUsedAt = now };
                CommitPeer(Tidy(record with { LastSentAt = sentAt, Sessions = [next, .. record.Sessions.Skip(1)] }));
                return message;
            }
            catch
            {
                ratchet.WipeExcept(session.Ratchet);
                throw;
            }
        }

        // ---------- For AccountMessaging ----------
        internal SuiteContext Suite => _suite;

        internal SealedStorage? Storage => _storage;

        internal PublicIdentity? LocalIdentity => _identity?.Public;

        internal CryptoResult<byte[]> SendAccountContent(string peerId, byte[] data)
        {
            return Run("Encrypting the message", () => Send(peerId, ContentKind.Account, data));
        }

        /// <summary>Decrypts a message between accounts.</summary>
        /// <param name="message">The message.</param>
        /// <param name="nameFor">Returns the name for the sender of a first message.</param>
        /// <param name="handler">Gets the name and the data before the state changes. The function that it returns runs afterwards.</param>
        internal CryptoResult<T> ReceiveAccountContent<T>(
            byte[] message,
            Func<SealedIdentity, byte[], string> nameFor,
            Func<string, byte[], Func<T>> handler)
        {
            return Run("Decrypting the message", () => Receive(
                null,
                message,
                (name, content) => handler(name, content.Require(ContentKind.Account).Data),
                (initiator, content) => nameFor(initiator, content.Require(ContentKind.Account).Data)));
        }

        /// <summary>Decrypts a message between accounts without changing anything.</summary>
        internal CryptoResult<T> PeekAccountContent<T>(byte[] message, Func<string?, SealedIdentity?, byte[], T> handler)
        {
            return Run("Identifying the sender", () =>
            {
                (HandshakeHeader? handshake, byte[] body) = Parse(message);
                (PeerRecord Record, Session Session)? known = FindSession(null, handshake, body);
                SealedIdentity? initiator = null;
                TripleRatchet original;
                if (known != null)
                {
                    original = known.Value.Session.Ratchet;
                }
                else
                {
                    (HandshakeSecrets secrets, initiator, PreKeyRecord signedPreKey) = OpenHandshake(handshake ?? throw NoSessionFor(null));
                    original = TripleRatchet.CreateResponder(_suite, secrets, signedPreKey);
                }

                TripleRatchet ratchet = original.Clone();
                try
                {
                    return handler(known?.Record.PeerId, initiator, Decrypt(ratchet, body).Require(ContentKind.Account).Data);
                }
                finally
                {
                    ratchet.WipeExcept(original);
                    if (known == null)
                    {
                        original.WipeExcept(null);
                    }
                }
            });
        }

        private static Func<byte[]> ReturnData(MessageContent content)
        {
            byte[] data = content.Require(ContentKind.Application).Data;
            return () => data;
        }

        /// <summary>Decrypts a message.</summary>
        /// <param name="peerId">The name of the peer, or <c>null</c> to find out who sent the message.</param>
        /// <param name="message">The message.</param>
        /// <param name="handler">
        /// Gets the name of the peer and the content before the state changes. The function that it returns runs afterwards.
        /// </param>
        /// <param name="nameFor">Returns the name for the sender of a first message, when <paramref name="peerId"/> is <c>null</c>.</param>
        private T Receive<T>(
            string? peerId,
            byte[] message,
            Func<string, MessageContent, Func<T>> handler,
            Func<SealedIdentity, MessageContent, string>? nameFor = null)
        {
            (HandshakeHeader? handshake, byte[] body) = Parse(message);
            (PeerRecord Record, Session Session)? known = FindSession(peerId, handshake, body);
            if (known != null)
            {
                return ReceiveInSession(known.Value.Record, known.Value.Session, body, handler);
            }

            return handshake != null
                ? ReceiveHandshake(peerId, handshake, body, handler, nameFor ?? ((initiator, _) => NameOf(initiator)))
                : throw NoSessionFor(peerId);
        }

        private (HandshakeHeader? Handshake, byte[] Body) Parse(byte[] message)
        {
            WireReader reader = new(Required(message, nameof(message)));
            _suite.ReadHeader(reader);
            byte type = reader.Byte();
            HandshakeHeader? handshake = type switch
            {
                HandshakeMessage => HandshakeHeader.Read(_suite, reader),
                RatchetMessage => null,
                _ => throw new ProtocolException(CryptoErrorCode.InvalidFormat, "Unknown type of message."),
            };
            return (handshake, reader.Rest());
        }

        /// <summary>
        /// Finds the session of a message. Without the name of the peer all sessions have to be tried, because nothing outside of the
        /// encrypted header tells them apart.
        /// </summary>
        private (PeerRecord Record, Session Session)? FindSession(string? peerId, HandshakeHeader? handshake, byte[] body)
        {
            IEnumerable<PeerRecord> records = peerId == null
                ? _peers.Values.OrderByDescending(record => record.PeerSentAt)
                : _peers.TryGetValue(Guarded.RequireName(peerId, nameof(peerId)), out PeerRecord? named) ? [named] : [];
            byte[]? handshakeId = handshake?.GetId();
            foreach (PeerRecord record in records)
            {
                Session? session = record.Sessions.FirstOrDefault(session => handshakeId == null
                    ? session.Ratchet.Recognizes(body)
                    : CryptoHelpers.ConstantTimeEquals(session.Origin.HandshakeId, handshakeId));
                if (session != null)
                {
                    return (record, session);
                }
            }

            return null;
        }

        private ProtocolException NoSessionFor(string? peerId)
        {
            return peerId != null && _peers.TryGetValue(peerId, out PeerRecord? record) && record.Sessions.Count > 0
                ? new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The message does not belong to a session with the peer.")
                : new ProtocolException(
                    CryptoErrorCode.NoSession,
                    peerId == null ? "The message does not belong to any session." : "There is no session with the peer.");
        }

        private T ReceiveInSession<T>(PeerRecord record, Session session, byte[] body, Func<string, MessageContent, Func<T>> handler)
        {
            TripleRatchet ratchet = session.Ratchet.Clone();
            Func<T> complete;
            try
            {
                MessageContent content = Decrypt(ratchet, body);
                complete = handler(record.PeerId, content);

                // The peer has the session, so the handshake is no longer needed.
                Session next = session with { Ratchet = ratchet, PendingHandshake = null, LastUsedAt = Now() };
                CommitPeer(WithReceived(record, session, next, content.SentAt));
            }
            catch
            {
                ratchet.WipeExcept(session.Ratchet);
                throw;
            }

            return complete();
        }

        private T ReceiveHandshake<T>(
            string? peerId,
            HandshakeHeader header,
            byte[] body,
            Func<string, MessageContent, Func<T>> handler,
            Func<SealedIdentity, MessageContent, string> nameFor)
        {
            (HandshakeSecrets secrets, SealedIdentity initiator, PreKeyRecord signedPreKey) = OpenHandshake(header);
            TripleRatchet initial = TripleRatchet.CreateResponder(_suite, secrets, signedPreKey);
            TripleRatchet ratchet = initial.Clone();
            Func<T> complete;
            try
            {
                // Nothing is stored and no pre-key is used up until the first message has proven to be authentic.
                MessageContent content = Decrypt(ratchet, body);
                string name = peerId ?? nameFor(initiator, content);
                PeerRecord? record = CheckIdentity(name, initiator.Identity);
                complete = handler(name, content);

                long now = Now();
                byte[] handshakeId = header.GetId();
                SessionOrigin origin = new(handshakeId, header.SignedPreKeyId, header.OneTimePreKeyId);
                PreKeyStore preKeys = _preKeys.Clone();
                preKeys.MarkUsed(header.SignedPreKeyId, header.OneTimePreKeyId, handshakeId);
                CommitPeerAndPreKeys(
                    WithSession(name, initiator.Identity, record, new Session(origin, ratchet, null, now, now), content.SentAt),
                    preKeys);
            }
            catch
            {
                ratchet.WipeExcept(null);
                initial.WipeExcept(null);
                throw;
            }

            initial.WipeExcept(ratchet);
            return complete();
        }

        private (HandshakeSecrets Secrets, SealedIdentity Initiator, PreKeyRecord SignedPreKey) OpenHandshake(HandshakeHeader header)
        {
            IdentityKeys identity = RequireIdentity();
            PreKeyRecord signedPreKey = _preKeys.GetSigned(header.SignedPreKeyId, Now(), (long)_options.SignedPreKeyRetention.TotalSeconds);
            if (_preKeys.WasUsed(header.SignedPreKeyId, header.GetId()))
            {
                throw new ProtocolException(CryptoErrorCode.DuplicateMessage, "The session was started before and has been deleted.");
            }

            PreKeyRecord? oneTimePreKey = header.OneTimePreKeyId == 0 ? null : _preKeys.GetOneTime(header.OneTimePreKeyId);
            (HandshakeSecrets secrets, SealedIdentity initiator) = Pqxdh.Respond(_suite, identity, header, signedPreKey, oneTimePreKey);
            return (secrets, initiator, signedPreKey);
        }

        private SealedSender IdentifyInitiator(HandshakeHeader handshake)
        {
            (HandshakeSecrets secrets, SealedIdentity initiator, _) = OpenHandshake(handshake);
            secrets.Wipe();
            return Describe(initiator);
        }

        private string NameOf(SealedIdentity initiator)
        {
            SealedSender sender = Describe(initiator);
            return sender.PeerId ?? sender.CertifiedName
                ?? throw new ProtocolException(
                    CryptoErrorCode.UnknownSender,
                    "The sender is unknown. Choose a name with the help of IdentifySender, and pass it to the method for a named peer.");
        }

        private SealedSender Describe(SealedIdentity initiator)
        {
            string? peerId = _peers.Values
                .FirstOrDefault(record => CryptoHelpers.ConstantTimeEquals(record.Identity, initiator.Identity.Digest))?.PeerId;
            string? certifiedName = null;
            if (initiator.Certificate != null)
            {
                SenderCertificate certificate = SenderCertificate.Read(initiator.Certificate);
                if (certificate.Certifies(_suite, initiator.Identity.Digest, _options.SenderCertificateKeys, _options.Clock()))
                {
                    certifiedName = certificate.UserId;
                }
            }

            return new SealedSender(peerId, certifiedName);
        }

        private MessageContent Decrypt(TripleRatchet ratchet, byte[] body)
        {
            RatchetLimits limits = Limits();
            byte[] plaintext = ratchet.Decrypt(body, limits);
            ratchet.Prune(limits);
            MessageContent content = MessageContent.Decode(plaintext);
            CryptoHelpers.SecureClear(plaintext);
            return content;
        }
    }
}
#endif
