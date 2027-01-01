// <copyright file="SenderKey.cs" company="Lucinda">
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
    /// <summary>Tells how many messages were sent with a sender key before it was replaced.</summary>
    internal readonly record struct ReplacedSenderKey(uint KeyId, uint MessageCount)
    {
        /// <summary>The number of replaced keys that a new key names.</summary>
        public const int MaxCount = 2;

        public static void WriteList(WireWriter writer, IReadOnlyList<ReplacedSenderKey> keys)
        {
            writer.Byte((byte)keys.Count);
            foreach (ReplacedSenderKey key in keys)
            {
                writer.UInt32(key.KeyId).UInt32(key.MessageCount);
            }
        }

        public static IReadOnlyList<ReplacedSenderKey> ReadList(WireReader reader)
        {
            int count = reader.Byte();
            if (count > MaxCount)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "Too many replaced sender keys.");
            }

            ReplacedSenderKey[] keys = new ReplacedSenderKey[count];
            for (int i = 0; i < count; i++)
            {
                keys[i] = new ReplacedSenderKey(reader.UInt32(), reader.UInt32());
            }

            return keys;
        }
    }

    /// <summary>The sender key with which the local user encrypts. Immutable.</summary>
    /// <param name="KeyId">A random identifier.</param>
    /// <param name="Generation">The creation time in milliseconds. A later key always has a higher value.</param>
    /// <param name="Replaced">The keys that were used before.</param>
    /// <param name="HeaderKey">The key that hides the numbers of the messages. It does not change.</param>
    /// <param name="ChainKey">The current chain key.</param>
    /// <param name="Next">The number of the next message.</param>
    /// <param name="SigningPublic">The public signing key.</param>
    /// <param name="SigningPrivate">The private signing key.</param>
    /// <param name="IsHybrid">Whether signatures have a post-quantum part.</param>
    /// <param name="CreatedAt">The creation time in seconds.</param>
    internal sealed record OwnSenderKey(
        uint KeyId,
        long Generation,
        IReadOnlyList<ReplacedSenderKey> Replaced,
        byte[] HeaderKey,
        byte[] ChainKey,
        uint Next,
        byte[] SigningPublic,
        byte[] SigningPrivate,
        bool IsHybrid,
        long CreatedAt)
    {
        /// <summary>
        /// How far the clock of a member may be ahead, in milliseconds. Later keys could not exceed a time that is far in the future.
        /// </summary>
        public const long MaxClockDifference = 24 * 60 * 60 * 1000;

        public static OwnSenderKey Create(SuiteContext suite, bool hybrid, DateTimeOffset now, OwnSenderKey? previous)
        {
            using AsymmetricKeyPair signing = SignerFor(suite, hybrid).GenerateKeyPair();
            return new OwnSenderKey(
                new WireReader(SecureRandom.GenerateBytes(4)).UInt32(),
                NextTime(now.ToUnixTimeMilliseconds(), previous?.Generation ?? 0),
                previous == null ? [] : [new ReplacedSenderKey(previous.KeyId, previous.Next), .. previous.Replaced.Take(ReplacedSenderKey.MaxCount - 1)],
                SecureRandom.GenerateBytes(Kdf.KeySize),
                SecureRandom.GenerateBytes(Kdf.KeySize),
                0,
                signing.PublicKey,
                signing.PrivateKey,
                hybrid,
                now.ToUnixTimeSeconds());
        }

        /// <summary>
        /// Returns the current time, or a later one when this is necessary to exceed the previous one. A previous time that is so far in the
        /// future that the other members reject it is ignored, because the clock was wrong and has been corrected.
        /// </summary>
        private static long NextTime(long now, long previous)
        {
            return previous > now + MaxClockDifference ? now : Math.Max(now, previous + 1);
        }

        public static HybridSigner SignerFor(SuiteContext suite, bool hybrid)
        {
            return hybrid ? suite.Signer : suite.ClassicalSigner;
        }

        public void Write(WireWriter writer)
        {
            writer.UInt32(KeyId).Int64(Generation);
            ReplacedSenderKey.WriteList(writer, Replaced);
            writer.Vector(HeaderKey).Vector(ChainKey).UInt32(Next).Vector(SigningPublic).Vector(SigningPrivate).Bool(IsHybrid).Int64(CreatedAt);
        }

        public static OwnSenderKey Read(WireReader reader)
        {
            return new OwnSenderKey(
                reader.UInt32(),
                reader.Int64(),
                ReplacedSenderKey.ReadList(reader),
                reader.Vector(),
                reader.Vector(),
                reader.UInt32(),
                reader.Vector(),
                reader.Vector(),
                reader.Bool(),
                reader.Int64());
        }

        public void Wipe()
        {
            CryptoHelpers.SecureClear(HeaderKey);
            CryptoHelpers.SecureClear(ChainKey);
            CryptoHelpers.SecureClear(SigningPrivate);
        }
    }

    /// <summary>What a member announces about its sender key. This does not change afterwards.</summary>
    /// <param name="KeyId">The identifier.</param>
    /// <param name="Generation">The creation time, which orders the keys of a member.</param>
    /// <param name="Replaced">The keys that this one replaced.</param>
    /// <param name="HeaderKey">The key that hides the numbers of the messages.</param>
    /// <param name="SigningPublic">The public signing key.</param>
    /// <param name="IsHybrid">Whether signatures have a post-quantum part.</param>
    internal sealed record SenderKeyInfo(
        uint KeyId,
        long Generation,
        IReadOnlyList<ReplacedSenderKey> Replaced,
        byte[] HeaderKey,
        byte[] SigningPublic,
        bool IsHybrid);

    /// <summary>
    /// The sender key of another member. The chain moves forward with every message, so a message key is gone after its use.
    /// </summary>
    internal sealed class RemoteSenderKey(SenderKeyInfo info, byte[] chainKey, uint next, SkippedKeys skipped)
    {
        // Sender keys have only one chain, so the store needs only one name.
        private static readonly byte[] ChainName = [0];
        private readonly SkippedKeys _skipped = skipped;
        private byte[] _chainKey = chainKey;

        // True when the array was created by this instance, so no other clone can use it.
        private bool _ownsChainKey;

        public SenderKeyInfo Info { get; } = info;

        /// <summary>Gets the number of the next message.</summary>
        public uint Next { get; private set; } = next;

        /// <summary>Gets the number of messages that the member sent before it replaced the key, or <c>null</c> while the key is in use.</summary>
        public uint? MessageCount { get; private init; }

        /// <summary>Gets the time in seconds when the replacement became known.</summary>
        public long ReplacedAt { get; private init; }

        public RemoteSenderKey Clone()
        {
            return Clone(MessageCount, ReplacedAt);
        }

        /// <summary>
        /// Ends the key. Later message numbers are rejected from now on, so whoever stole the key cannot use it any more.
        /// </summary>
        public RemoteSenderKey Replace(uint messageCount, long now)
        {
            return MessageCount == null ? Clone(messageCount, now) : this;
        }

        /// <summary>Deletes stored message keys that have expired.</summary>
        /// <returns>This instance when there are none, or its successor.</returns>
        public RemoteSenderKey Prune(RatchetLimits limits)
        {
            if (!_skipped.NeedsPruning(limits.MaxStoredKeys, limits.OldestAllowed))
            {
                return this;
            }

            RemoteSenderKey next = Clone();
            next._skipped.Prune(limits.MaxStoredKeys, limits.OldestAllowed);
            WipeExcept(next);
            return next;
        }

        /// <summary>Returns the key of a message. Changes the state, so it has to be called on a clone.</summary>
        public byte[] TakeMessageKey(uint number, RatchetLimits limits)
        {
            if (number >= MessageCount)
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The sender had already replaced this key.");
            }

            if (number < Next)
            {
                return _skipped.Take(ChainName, number, limits.OldestAllowed)
                    ?? throw new ProtocolException(CryptoErrorCode.DuplicateMessage, "The message was already received, or its key has expired.");
            }

            SkippedKeys.Skip(
                Next,
                number,
                limits.MaxSkip,
                Advance,
                (skippedNumber, key) => _skipped.Add([.. ChainName], skippedNumber, key, limits.Now));
            byte[] messageKey = Advance();
            _skipped.Prune(limits.MaxStoredKeys, limits.OldestAllowed);
            return messageKey;
        }

        public void Write(WireWriter writer)
        {
            writer.UInt32(Info.KeyId).Int64(Info.Generation);
            ReplacedSenderKey.WriteList(writer, Info.Replaced);
            writer
                .Vector(Info.HeaderKey)
                .Vector(Info.SigningPublic)
                .Bool(Info.IsHybrid)
                .Vector(_chainKey)
                .UInt32(Next)
                .Bool(MessageCount != null)
                .UInt32(MessageCount ?? 0)
                .Int64(ReplacedAt);
            _skipped.Write(writer);
        }

        public static RemoteSenderKey Read(WireReader reader)
        {
            SenderKeyInfo info = new(reader.UInt32(), reader.Int64(), ReplacedSenderKey.ReadList(reader), reader.Vector(), reader.Vector(), reader.Bool());
            byte[] chainKey = reader.Vector();
            uint next = reader.UInt32();
            bool isReplaced = reader.Bool();
            uint messageCount = reader.UInt32();
            long replacedAt = reader.Int64();
            return new RemoteSenderKey(info, chainKey, next, SkippedKeys.Read(reader))
            {
                MessageCount = isReplaced ? messageCount : null,
                ReplacedAt = replacedAt,
            };
        }

        /// <summary>Wipes the secrets that this state has and <paramref name="other"/> has not.</summary>
        public void WipeExcept(RemoteSenderKey? other)
        {
            HashSet<byte[]> kept = new(ReferenceEqualityComparer.Instance);
            if (other == null)
            {
                CryptoHelpers.SecureClear(Info.HeaderKey);
            }
            else
            {
                kept.Add(other._chainKey);
                kept.UnionWith(other._skipped.Secrets());
            }

            foreach (byte[] secret in _skipped.Secrets().Append(_chainKey).Where(secret => !kept.Contains(secret)))
            {
                CryptoHelpers.SecureClear(secret);
            }
        }

        private RemoteSenderKey Clone(uint? messageCount, long replacedAt)
        {
            return new RemoteSenderKey(Info, _chainKey, Next, _skipped.Clone()) { MessageCount = messageCount, ReplacedAt = replacedAt };
        }

        private byte[] Advance()
        {
            (byte[] next, byte[] messageKey) = EllipticRatchet.ChainKdf(_chainKey);
            if (_ownsChainKey)
            {
                CryptoHelpers.SecureClear(_chainKey);
            }

            _chainKey = next;
            _ownsChainKey = true;
            Next++;
            return messageKey;
        }
    }
}
#endif
