// <copyright file="PreKeyStore.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol.Handshake
{
    /// <summary>
    /// The private pre-keys of the local user. The instance is immutable from the outside: changes are made on a
    /// clone, which replaces the original after it was stored.
    /// </summary>
    internal sealed class PreKeyStore
    {
        private readonly List<SignedEntry> _signed = [];
        private readonly SortedDictionary<long, PreKeyRecord> _oneTime = [];
        private const long MaxClockDifference = 3600;
        private long _nextId = 1;

        /// <summary>
        /// Gets a random value that identifies the store. A server recognizes by it that the identity has moved to a new device, and that
        /// the private parts of the earlier pre-keys are gone.
        /// </summary>
        public byte[] StoreId { get; private init; } = Utilities.SecureRandom.GenerateBytes(16);

        public int OneTimeCount => _oneTime.Count;

        public int SignedCount => _signed.Count;

        public PreKeyRecord? CurrentSigned => _signed.Count == 0 ? null : _signed[^1].Record;

        public PreKeyStore Clone()
        {
            PreKeyStore clone = new() { _nextId = _nextId, StoreId = StoreId };
            clone._signed.AddRange(_signed.Select(entry => new SignedEntry(entry.Record, entry.UsedHandshakes)));
            foreach (KeyValuePair<long, PreKeyRecord> pair in _oneTime)
            {
                clone._oneTime.Add(pair.Key, pair.Value);
            }

            return clone;
        }

        /// <summary>
        /// Creates a signed pre-key when there is none or when the current one is due. One from the future is due as well: the clock was wrong when it was created, and the key would stay for
        /// a very long time otherwise.
        /// </summary>
        public void RotateSigned(SuiteContext suite, IdentityKeys identity, long now, long interval, bool force)
        {
            PreKeyRecord? current = CurrentSigned;
            if (force || current == null || now - current.CreatedAt >= interval || current.CreatedAt - now > MaxClockDifference)
            {
                _signed.Add(new SignedEntry(PreKeyRecord.Generate(suite, identity, PublicPreKey.SignedPurpose, TakeId(now), now), []));
            }

        }

        /// <summary>Tells whether there are signed pre-keys whose retention time has passed.</summary>
        public bool HasExpired(long now, long retention)
        {
            return _signed.Count > 0 && IsExpired(0, now, retention);
        }

        /// <summary>Drops the signed pre-keys whose retention time has passed.</summary>
        /// <returns><c>true</c> when there were any.</returns>
        public bool RemoveExpired(long now, long retention)
        {
            // The keys are in the order of their creation, so the expired ones come first.
            int count = 0;
            while (count < _signed.Count && IsExpired(count, now, retention))
            {
                count++;
            }

            _signed.RemoveRange(0, count);
            return count > 0;
        }

        /// <summary>Creates one-time pre-keys and returns their public parts with signatures.</summary>
        public List<PublicPreKey> AddOneTime(SuiteContext suite, IdentityKeys identity, int count, int maxCount, long now)
        {
            List<PublicPreKey> created = new(count);
            for (int i = 0; i < count; i++)
            {
                PreKeyRecord record = PreKeyRecord.Generate(suite, identity, PublicPreKey.OneTimePurpose, TakeId(now), now);
                _oneTime.Add(record.Public.Id, record.WithoutSignature());
                created.Add(record.Public);
            }

            while (_oneTime.Count > maxCount)
            {
                _oneTime.Remove(_oneTime.Keys.First());
            }

            return created;
        }

        public PreKeyRecord GetSigned(long id, long now, long retention)
        {
            int index = _signed.FindIndex(entry => entry.Record.Public.Id == id);
            return index >= 0 && !IsExpired(index, now, retention)
                ? _signed[index].Record
                : throw new ProtocolException(
                    CryptoErrorCode.PreKeyUnavailable,
                    "The message was created with a signed pre-key that is unknown or has expired.");
        }

        public PreKeyRecord GetOneTime(long id)
        {
            return _oneTime.TryGetValue(id, out PreKeyRecord? record)
                ? record
                : throw new ProtocolException(
                    CryptoErrorCode.PreKeyUnavailable,
                    "The message was created with a one-time pre-key that is unknown or was already used.");
        }

        /// <summary>
        /// Handshakes without a one-time pre-key can be replayed. They are remembered as long as the signed
        /// pre-key exists; afterwards they fail because the key is gone.
        /// </summary>
        public bool WasUsed(long signedId, byte[] handshakeId)
        {
            return _signed.Find(entry => entry.Record.Public.Id == signedId)?.UsedHandshakes.Contains(Convert.ToHexString(handshakeId)) == true;
        }

        /// <summary>Makes sure that a handshake cannot be repeated.</summary>
        /// <returns><c>true</c> when this changed the store.</returns>
        public bool MarkUsed(long signedId, long oneTimeId, byte[] handshakeId)
        {
            if (oneTimeId != 0)
            {
                return _oneTime.Remove(oneTimeId);
            }

            int index = _signed.FindIndex(entry => entry.Record.Public.Id == signedId);
            if (index < 0 || WasUsed(signedId, handshakeId))
            {
                return false;
            }

            _signed[index] = new SignedEntry(_signed[index].Record, [.. _signed[index].UsedHandshakes, Convert.ToHexString(handshakeId)]);
            return true;
        }

        /// <summary>Tells whether the two stores have the same keys. The used handshakes are not compared.</summary>
        public bool HasSameKeysAs(PreKeyStore other)
        {
            return _signed.Select(entry => entry.Record).SequenceEqual(other._signed.Select(entry => entry.Record))
                && _oneTime.Count == other._oneTime.Count
                && _nextId == other._nextId;
        }

        /// <summary>
        /// Writes the used handshakes. They are stored apart from the keys, because they change without them and are much smaller.
        /// </summary>
        public void WriteUsedHandshakes(WireWriter writer)
        {
            writer.UInt32((uint)_signed.Count);
            foreach (SignedEntry entry in _signed)
            {
                writer.Int64(entry.Record.Public.Id).UInt32((uint)entry.UsedHandshakes.Count);
                foreach (string handshake in entry.UsedHandshakes)
                {
                    writer.Vector(Convert.FromHexString(handshake));
                }
            }
        }

        public void ReadUsedHandshakes(WireReader reader)
        {
            int count = reader.Count(12);
            for (int i = 0; i < count; i++)
            {
                long signedId = reader.Int64();
                SignedEntry? entry = _signed.Find(candidate => candidate.Record.Public.Id == signedId);
                int usedCount = reader.Count(4);
                for (int j = 0; j < usedCount; j++)
                {
                    string handshake = Convert.ToHexString(reader.Vector());
                    entry?.UsedHandshakes.Add(handshake);
                }
            }
        }

        public void Write(WireWriter writer)
        {
            writer.Vector(StoreId).Int64(_nextId).UInt32((uint)_signed.Count);
            _signed.ForEach(entry => entry.Record.Write(writer));
            writer.UInt32((uint)_oneTime.Count);
            foreach (PreKeyRecord record in _oneTime.Values)
            {
                record.Write(writer);
            }
        }

        public static PreKeyStore Read(WireReader reader)
        {
            PreKeyStore store = new() { StoreId = reader.Vector(), _nextId = reader.Int64() };
            int signedCount = reader.Count(PublicPreKey.MinEncodedSize);
            for (int i = 0; i < signedCount; i++)
            {
                store._signed.Add(new SignedEntry(PreKeyRecord.Read(reader), []));
            }

            int oneTimeCount = reader.Count(PublicPreKey.MinEncodedSize);
            for (int i = 0; i < oneTimeCount; i++)
            {
                PreKeyRecord record = PreKeyRecord.Read(reader);
                if (!store._oneTime.TryAdd(record.Public.Id, record))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The storage contains a pre-key twice.");
                }
            }

            return store;
        }

        /// <summary>Wipes the private keys that this store has and <paramref name="other"/> has not.</summary>
        public void WipeExcept(PreKeyStore? other)
        {
            HashSet<PreKeyRecord> kept = other == null ? [] : [.. other.Records()];
            foreach (PreKeyRecord record in Records().Where(record => !kept.Contains(record)))
            {
                record.Wipe();
            }
        }

        private IEnumerable<PreKeyRecord> Records()
        {
            return _signed.Select(entry => entry.Record).Concat(_oneTime.Values);
        }

        /// <summary>A key is kept for the retention time after its successor was created. The newest one does not expire.</summary>
        private bool IsExpired(int index, long now, long retention)
        {
            return index < _signed.Count - 1 && now - _signed[index + 1].Record.CreatedAt >= retention;
        }

        /// <summary>
        /// Returns an ID that is higher than all before. It follows the clock, so that this is also true after the identity was
        /// imported on a new device, which does not know the earlier IDs.
        /// </summary>
        private long TakeId(long now)
        {
            long id = Math.Max(now * 1000, _nextId);
            _nextId = id + 1;
            return id;
        }

        private sealed record SignedEntry(PreKeyRecord Record, HashSet<string> UsedHandshakes);
    }
}
#endif
