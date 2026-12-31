// <copyright file="GroupSession.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Ratchet;
using Lucinda.Utilities;

namespace Lucinda.Protocol.SenderKeys
{
    /// <summary>
    /// Group messaging with sender keys. Each member encrypts a message once, with a key that it has sent to the other members
    /// through <see cref="SecureMessaging.SendGroupKey"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The application decides who belongs to the group, with <see cref="AddParticipant"/> and <see cref="RemoveParticipant"/> on the
    /// device of every member. A sender key from anybody else is rejected.
    /// </para>
    /// <para>
    /// Every message has its own key, which is deleted after use (forward secrecy). A group recovers from a compromise only when
    /// the members replace their sender keys, so keys expire after <see cref="GroupSessionOptions.KeyLifetime"/> and
    /// <see cref="GroupSessionOptions.MaxMessagesPerKey"/>, and when a member is removed.
    /// </para>
    /// <para>All members are thread-safe. A method that fails changes nothing.</para>
    /// </remarks>
    public sealed class GroupSession : IGroupSession
    {
        private const string StateLabel = "Lucinda-2.0/group-state";
        private const string SignaturePurpose = "group-message";
        private const byte GroupMessageType = 3;
        private const byte DistributionType = 4;
        private const byte StateType = 5;
        private const int MaxIdSize = 1024;

        // How many parts of the chain of one sender key are kept when a member missed too many messages.
        private const int MaxParts = 3;

        private readonly object _lock = new();
        private readonly GroupSessionOptions _options;
        private readonly SuiteContext _suite;

        // Everybody in the group except the local user. The newest key of a member comes first. Earlier ones are kept for messages that
        // arrive late.
        private readonly Dictionary<string, List<RemoteSenderKey>> _members = new(StringComparer.Ordinal);
        private OwnSenderKey? _own;
        private bool _rekeyRequired;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="GroupSession"/> class.
        /// </summary>
        /// <param name="groupId">The identifier of the group.</param>
        /// <param name="localParticipantId">
        /// The participant ID of the local user. The other members have to use it as the peer name of the local user in
        /// <see cref="SecureMessaging"/>.
        /// </param>
        /// <param name="options">The options, or <c>null</c> for the default options.</param>
        /// <exception cref="ArgumentException">An argument is missing or too long.</exception>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        public GroupSession(string groupId, string localParticipantId, GroupSessionOptions? options = null)
        {
            GroupId = CheckId(groupId, nameof(groupId));
            LocalParticipantId = CheckId(localParticipantId, nameof(localParticipantId));
            _options = (options ?? new GroupSessionOptions()).Clone();
            _options.Validate();
            try
            {
                _suite = SuiteContext.Create(_options.Suite, _options.CryptoProvider);
            }
            catch (ProtocolException ex)
            {
                throw new PlatformNotSupportedException(ex.Message);
            }
        }

        /// <inheritdoc/>
        public string GroupId { get; }

        /// <inheritdoc/>
        public string LocalParticipantId { get; }

        /// <inheritdoc/>
        public bool IsInitialized
        {
            get
            {
                lock (_lock)
                {
                    return _own != null;
                }
            }
        }

        /// <inheritdoc/>
        public bool IsRekeyRequired
        {
            get
            {
                lock (_lock)
                {
                    return _own != null && MustRekey(_own);
                }
            }
        }

        /// <inheritdoc/>
        public CryptoResult<bool> Initialize()
        {
            return Run("Creating the sender key", () => _own == null
                ? ReplaceOwnKey()
                : throw new ProtocolException(CryptoErrorCode.InvalidArgument, "There is a sender key already. Use ReKey to replace it."));
        }

        /// <inheritdoc/>
        public CryptoResult<bool> ReKey()
        {
            return Run("Replacing the sender key", ReplaceOwnKey);
        }

        /// <inheritdoc/>
        public CryptoResult<bool> AddParticipant(string participantId)
        {
            return Run("Adding the participant", () =>
            {
                CheckMemberId(participantId);
                return participantId != LocalParticipantId
                    ? _members.TryAdd(participantId, [])
                    : throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The local user belongs to the group already.");
            });
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> CreateDistributionMessage()
        {
            return Run("Exporting the sender key", () =>
            {
                OwnSenderKey own = RequireUsableKey();
                using WireWriter writer = new();
                _suite.WriteHeader(writer);
                writer
                    .Byte(DistributionType)
                    .Text(GroupId)
                    .Text(LocalParticipantId)
                    .UInt32(own.KeyId)
                    .Int64(own.Generation);
                ReplacedSenderKey.WriteList(writer, own.Replaced);
                return writer
                    .UInt32(own.Next)
                    .Vector(own.ChainKey)
                    .Bool(own.IsHybrid)
                    .Vector(own.SigningPublic)
                    .ToArray();
            });
        }

        /// <inheritdoc/>
        public CryptoResult<bool> ProcessDistributionMessage(string participantId, byte[] distributionData)
        {
            return Run("Importing the sender key", () => PrepareDistribution(participantId, distributionData)());
        }

        /// <summary>
        /// Checks a sender key, and returns the function that adds it. <see cref="SecureMessaging"/> calls it after it has stored its own
        /// state.
        /// </summary>
        internal Func<bool> PrepareDistribution(string participantId, byte[] distributionData)
        {
            lock (_lock)
            {
                Required(participantId, nameof(participantId));
                if (_disposed || !_members.ContainsKey(participantId))
                {
                    throw new ProtocolException(CryptoErrorCode.NotAMember, $"'{participantId}' is not a member of the group.");
                }

                WireReader reader = new(Required(distributionData, nameof(distributionData)));
                _suite.ReadHeader(reader);
                if (reader.Byte() != DistributionType)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a sender key.");
                }

                if (reader.Text(MaxIdSize) != GroupId)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The sender key belongs to another group.");
                }

                if (reader.Text(MaxIdSize) != participantId)
                {
                    throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The sender key belongs to another participant.");
                }

                uint keyId = reader.UInt32();
                long generation = reader.Int64();
                IReadOnlyList<ReplacedSenderKey> replaced = ReplacedSenderKey.ReadList(reader);
                uint next = reader.UInt32();
                byte[] chainKey = reader.Vector(Kdf.KeySize);
                bool isHybrid = reader.Bool();
                byte[] signingPublic = reader.Vector(OwnSenderKey.SignerFor(_suite, isHybrid).PublicKeySize);
                reader.End();
                if (chainKey.Length != Kdf.KeySize || signingPublic.Length != OwnSenderKey.SignerFor(_suite, isHybrid).PublicKeySize)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The sender key has an unexpected size.");
                }

                if (generation > _options.Clock().ToUnixTimeMilliseconds() + OwnSenderKey.MaxClockDifference)
                {
                    throw new ProtocolException(CryptoErrorCode.OutdatedKey, "The sender key claims to be from the future.");
                }

                RemoteSenderKey key = new(new SenderKeyInfo(keyId, generation, replaced, signingPublic, isHybrid), chainKey, next, new SkippedKeys());
                RequireUseful(_members[participantId], key);
                return () =>
                {
                    lock (_lock)
                    {
                        AddMemberKey(participantId, key);
                        return true;
                    }
                };
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> Encrypt(byte[] plaintext)
        {
            return Run("Encrypting the group message", () =>
            {
                Required(plaintext, nameof(plaintext));
                OwnSenderKey own = RequireUsableKey();
                (byte[] nextChainKey, byte[] messageKey) = EllipticRatchet.ChainKdf(own.ChainKey);

                using WireWriter writer = new();
                _suite.WriteHeader(writer);
                writer.Byte(GroupMessageType).Text(GroupId).Text(LocalParticipantId).UInt32(own.KeyId).UInt32(own.Next);
                byte[] content = MessageContent.Encode(ContentKind.Application, _options.Clock().ToUnixTimeMilliseconds(), plaintext);
                writer.Vector(_suite.Cipher.Encrypt(messageKey, _suite.Label("group-message"), content, writer.ToArray()));
                CryptoHelpers.SecureClear(content);
                CryptoHelpers.SecureClear(messageKey);

                // The signature covers everything: the group, the sender, the position and the whole ciphertext.
                writer.Raw(OwnSenderKey.SignerFor(_suite, own.IsHybrid).Sign(own.SigningPrivate, SignaturePurpose, writer.ToArray()));
                _own = own with { ChainKey = nextChainKey, Next = own.Next + 1 };
                CryptoHelpers.SecureClear(own.ChainKey);
                return writer.ToArray();
            });
        }

        /// <inheritdoc/>
        public CryptoResult<ReceivedGroupMessage> Decrypt(byte[] message)
        {
            return Run("Decrypting the group message", () =>
            {
                WireReader reader = new(Required(message, nameof(message)));
                _suite.ReadHeader(reader);
                if (reader.Byte() != GroupMessageType)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a group message.");
                }

                if (reader.Text(MaxIdSize) != GroupId)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The message belongs to another group.");
                }

                string senderId = reader.Text(MaxIdSize);
                if (senderId == LocalParticipantId)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidArgument, "Own messages cannot be decrypted, because their keys are deleted.");
                }

                uint keyId = reader.UInt32();
                uint number = reader.UInt32();
                byte[] associatedData = message[..reader.Position];
                byte[] ciphertext = reader.Vector();
                byte[] signedData = message[..reader.Position];
                byte[] signature = reader.Rest();

                DropExpiredKeys();
                List<RemoteSenderKey>? keys = _members.GetValueOrDefault(senderId);
                int index = keys == null ? -1 : FindKey(keys, keyId, number);
                if (index < 0)
                {
                    throw new ProtocolException(CryptoErrorCode.NoSession, $"The sender key of '{senderId}' is missing.");
                }

                RemoteSenderKey key = keys![index];
                if (!OwnSenderKey.SignerFor(_suite, key.Info.IsHybrid).Verify(key.Info.SigningPublic, SignaturePurpose, signedData, signature))
                {
                    throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The signature of the message is invalid.");
                }

                RemoteSenderKey next = key.Clone();
                try
                {
                    byte[] messageKey = next.TakeMessageKey(number, Limits());
                    byte[] content = _suite.Cipher.Decrypt(messageKey, _suite.Label("group-message"), ciphertext, associatedData);
                    byte[] data = MessageContent.Decode(content, ContentKind.Application).Data;
                    CryptoHelpers.SecureClear(messageKey);
                    CryptoHelpers.SecureClear(content);
                    keys[index] = next;
                    key.WipeExcept(next);
                    return new ReceivedGroupMessage(senderId, data);
                }
                catch
                {
                    next.WipeExcept(key);
                    throw;
                }
            });
        }

        /// <inheritdoc/>
        public bool RemoveParticipant(string participantId)
        {
            lock (_lock)
            {
                // The key is replaced in any case, because the participant may have got it in another way.
                _rekeyRequired |= _own != null;
                if (participantId == null || !_members.Remove(participantId, out List<RemoteSenderKey>? keys))
                {
                    return false;
                }

                keys.ForEach(key => key.WipeExcept(null));
                return true;
            }
        }

        /// <inheritdoc/>
        public IReadOnlyList<string> GetParticipants()
        {
            lock (_lock)
            {
                return [.. _members.Keys];
            }
        }

        /// <inheritdoc/>
        public bool HasParticipant(string participantId)
        {
            lock (_lock)
            {
                return participantId != null && _members.ContainsKey(participantId);
            }
        }

        /// <inheritdoc/>
        public bool HasSenderKey(string participantId)
        {
            lock (_lock)
            {
                return participantId != null && _members.TryGetValue(participantId, out List<RemoteSenderKey>? keys) && keys.Count > 0;
            }
        }

        /// <summary>
        /// Encrypts the state of the session, so that the application can store it. Store it after every message, and never go back to an
        /// older state.
        /// </summary>
        /// <param name="storageKey">A key of 32 bytes.</param>
        /// <returns>The encrypted state.</returns>
        public CryptoResult<byte[]> ExportState(byte[] storageKey)
        {
            return Run("Exporting the group session", () =>
            {
                CheckStorageKey(storageKey);
                DropExpiredKeys();
                using WireWriter writer = new();
                _suite.WriteHeader(writer);
                writer.Byte(StateType).Text(GroupId).Text(LocalParticipantId).Bool(_rekeyRequired).Bool(_own != null);
                _own?.Write(writer);
                writer.UInt32((uint)_members.Count);
                foreach (KeyValuePair<string, List<RemoteSenderKey>> member in _members)
                {
                    writer.Text(member.Key).UInt32((uint)member.Value.Count);
                    member.Value.ForEach(key => key.Write(writer));
                }

                byte[] state = writer.ToArray();
                byte[] encrypted = _suite.Cipher.Encrypt(storageKey, StateLabel, state, []);
                CryptoHelpers.SecureClear(state);
                return encrypted;
            });
        }

        /// <summary>
        /// Creates a session from a state that <see cref="ExportState"/> returned.
        /// </summary>
        /// <param name="state">The encrypted state.</param>
        /// <param name="storageKey">The key that was used for the export.</param>
        /// <param name="options">The options, which need the same cipher suite as before.</param>
        /// <returns>The session, or a failure.</returns>
        public static CryptoResult<GroupSession> ImportState(byte[] state, byte[] storageKey, GroupSessionOptions? options = null)
        {
            return Guarded.Run("Importing the group session", () =>
            {
                CheckStorageKey(storageKey);
                byte[] data = SuiteContext.FindCipher(options?.CryptoProvider).Decrypt(storageKey, StateLabel, Required(state, nameof(state)), []);
                WireReader reader = new(data);
                SuiteContext.ReadSuite(reader);
                if (reader.Byte() != StateType)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a group session.");
                }

                GroupSession session = new(reader.Text(MaxIdSize), reader.Text(MaxIdSize), options);
                session._suite.ReadHeader(new WireReader(data));
                session._rekeyRequired = reader.Bool();
                session._own = reader.Bool() ? OwnSenderKey.Read(reader) : null;
                int memberCount = reader.Count(8);
                for (int i = 0; i < memberCount; i++)
                {
                    string name = reader.Text(MaxIdSize);
                    List<RemoteSenderKey> keys = [];
                    int keyCount = reader.Count(8);
                    for (int j = 0; j < keyCount; j++)
                    {
                        keys.Add(RemoteSenderKey.Read(reader));
                    }

                    session._members.Add(name, keys);
                }

                reader.End();
                CryptoHelpers.SecureClear(data);
                return session;
            });
        }

        /// <summary>Wipes the keys from memory.</summary>
        public void Dispose()
        {
            lock (_lock)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                _own?.Wipe();
                _own = null;
                foreach (List<RemoteSenderKey> keys in _members.Values)
                {
                    keys.ForEach(key => key.WipeExcept(null));
                }

                _members.Clear();
            }
        }

        private static string CheckId(string value, string name)
        {
            try
            {
                CheckMemberId(value);
                return value;
            }
            catch (ProtocolException ex)
            {
                throw new ArgumentException(ex.Message, name);
            }
        }

        private static void CheckMemberId(string value)
        {
            if (System.Text.Encoding.UTF8.GetByteCount(Guarded.RequireName(value, "ID")) > MaxIdSize)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"An ID can have at most {MaxIdSize} bytes.");
            }
        }

        private static void CheckStorageKey(byte[] storageKey)
        {
            if (storageKey?.Length != Kdf.KeySize)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The storage key must have 32 bytes.");
            }
        }

        private static T Required<T>(T? value, string name)
            where T : class
        {
            return value ?? throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.");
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
                    throw new ObjectDisposedException(nameof(GroupSession));
                }
#endif
                return Guarded.Run(operation, action);
            }
        }

        private long Now()
        {
            return _options.Clock().ToUnixTimeSeconds();
        }

        private RatchetLimits Limits()
        {
            return new RatchetLimits(
                _options.MaxSkippedMessages,
                _options.MaxSkippedMessages,
                (long)_options.MessageKeyLifetime.TotalSeconds,
                0,
                Now());
        }

        private bool MustRekey(OwnSenderKey own)
        {
            return _rekeyRequired
                || own.Next >= (uint)_options.MaxMessagesPerKey
                || Now() - own.CreatedAt >= (long)_options.KeyLifetime.TotalSeconds;
        }

        private OwnSenderKey RequireUsableKey()
        {
            if (_own == null)
            {
                throw new ProtocolException(CryptoErrorCode.NoSession, "Call Initialize first.");
            }

            return MustRekey(_own)
                ? throw new ProtocolException(
                    CryptoErrorCode.RekeyRequired,
                    "The sender key must be replaced. Call ReKey and send the new key to all members.")
                : _own;
        }

        private bool ReplaceOwnKey()
        {
            OwnSenderKey next = OwnSenderKey.Create(_suite, _options.PostQuantumSignatures && _suite.Kem != null, _options.Clock(), _own);
            _own?.Wipe();
            _own = next;
            _rekeyRequired = false;
            return true;
        }

        /// <summary>Finds the part of a sender key that a message number belongs to.</summary>
        private static int FindKey(List<RemoteSenderKey> keys, uint keyId, uint number)
        {
            // The part that ends first after the message, or any part when there is none.
            int best = -1;
            long bestEnd = 0;
            for (int i = 0; i < keys.Count; i++)
            {
                long end = keys[i].MessageCount ?? long.MaxValue;
                if (keys[i].Info.KeyId == keyId && (best < 0 || (number < end && (end < bestEnd || number >= bestEnd))))
                {
                    best = i;
                    bestEnd = end;
                }
            }

            return best;
        }

        /// <summary>Fails when the key is older than the known ones, and not one of those that the newest one replaced.</summary>
        private static void RequireUseful(List<RemoteSenderKey> keys, RemoteSenderKey key)
        {
            if (keys.Count > 0
                && key.Info.Generation <= keys[0].Info.Generation
                && !keys.Exists(known => known.Info.KeyId == key.Info.KeyId)
                && CountOf(keys[0].Info.Replaced, key.Info.KeyId) == null)
            {
                throw new ProtocolException(CryptoErrorCode.OutdatedKey, "A later sender key of the member is known.");
            }
        }

        /// <summary>Adds a key at the place that its age demands, and ends the keys that were replaced.</summary>
        private void AddMemberKey(string participantId, RemoteSenderKey key)
        {
            if (!_members.TryGetValue(participantId, out List<RemoteSenderKey>? keys))
            {
                throw new ProtocolException(CryptoErrorCode.NotAMember, $"'{participantId}' is not a member of the group.");
            }

            DropExpiredKeys();
            RequireUseful(keys, key);
            long now = Now();
            int index = FindKey(keys, key.Info.KeyId, uint.MaxValue - 1);
            if (index >= 0)
            {
                RemoteSenderKey known = keys[index];
                if (!CryptoHelpers.ConstantTimeEquals(known.Info.SigningPublic, key.Info.SigningPublic))
                {
                    throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The sender key contradicts an earlier one.");
                }

                // The key was sent again. Going back to an earlier position would allow replays. Going forward helps a member
                // who missed so many messages that it cannot get there by itself. The part before is kept for messages under way.
                if (known.MessageCount == null && key.Next > known.Next && key.Next - known.Next > (uint)_options.MaxSkippedMessages)
                {
                    keys[index] = known.Replace(key.Next, now);
                    keys.Insert(index, key);
                    int oldest = FindKey(keys, key.Info.KeyId, 0);
                    if (keys.Count(candidate => candidate.Info.KeyId == key.Info.KeyId) > MaxParts)
                    {
                        keys[oldest].WipeExcept(null);
                        keys.RemoveAt(oldest);
                    }
                }

                return;
            }

            if (keys.Count > 0 && key.Info.Generation <= keys[0].Info.Generation)
            {
                // An earlier key arrives after its successor. It is only good for messages from before the replacement.
                keys.Add(key.Replace(CountOf(keys[0].Info.Replaced, key.Info.KeyId)!.Value, now));
                keys.Sort((first, second) => second.Info.Generation.CompareTo(first.Info.Generation));
                return;
            }

            for (int i = keys.Count - 1; i >= 0; i--)
            {
                uint? count = CountOf(key.Info.Replaced, keys[i].Info.KeyId);
                if (count == null)
                {
                    keys[i].WipeExcept(null);
                    keys.RemoveAt(i);
                }
                else
                {
                    keys[i] = keys[i].Replace(count.Value, now);
                }
            }

            keys.Insert(0, key);
        }

        private static uint? CountOf(IReadOnlyList<ReplacedSenderKey> replaced, uint keyId)
        {
            foreach (ReplacedSenderKey key in replaced)
            {
                if (key.KeyId == keyId)
                {
                    return key.MessageCount;
                }
            }

            return null;
        }

        /// <summary>Deletes replaced keys and stored message keys when no message can be under way any more.</summary>
        private void DropExpiredKeys()
        {
            long oldest = Now() - (long)_options.MessageKeyLifetime.TotalSeconds;
            foreach (List<RemoteSenderKey> keys in _members.Values)
            {
                foreach (RemoteSenderKey expired in keys.Where(key => key.MessageCount != null && key.ReplacedAt < oldest).ToArray())
                {
                    expired.WipeExcept(null);
                    keys.Remove(expired);
                }

                for (int i = 0; i < keys.Count; i++)
                {
                    keys[i] = keys[i].Prune(Limits());
                }
            }
        }
    }
}
#endif
