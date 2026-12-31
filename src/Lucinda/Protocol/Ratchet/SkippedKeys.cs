// <copyright file="SkippedKeys.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>
    /// Message keys of messages that have not arrived yet, grouped by the chain they belong to.
    /// A chain is identified by its header key in the Double Ratchet, and by its epoch in the post-quantum ratchet.
    /// </summary>
    /// <remarks>
    /// Clones share their content until one of them is changed, so cloning a session for every message is cheap.
    /// </remarks>
    internal sealed class SkippedKeys
    {
        private const int MinEncodedEntrySize = 16;
        private List<Chain> _chains;
        private bool _shared;

        public SkippedKeys()
        {
            _chains = [];
        }

        private SkippedKeys(List<Chain> chains)
        {
            _chains = chains;
            _shared = true;
        }

        public int Count => _chains.Sum(chain => chain.Keys.Count);

        public IEnumerable<byte[]> ChainIds => _chains.Select(chain => chain.Id);

        /// <summary>Gets a value that changes when, and only when, the content changes.</summary>
        public object Content => _chains;

        public SkippedKeys Clone()
        {
            _shared = true;
            return new SkippedKeys(_chains);
        }

        public void Add(byte[] chainId, uint number, byte[] key, long now)
        {
            Unshare();
            Chain? chain = Find(chainId);
            if (chain == null)
            {
                chain = new Chain(chainId, []);
                _chains.Add(chain);
            }

            chain.Keys[number] = new Entry(key, now, true);
        }

        /// <summary>
        /// Removes a key and returns a copy of it. The original may still belong to the state that this one was
        /// cloned from; it is wiped when that state is replaced. A key that was stored before
        /// <paramref name="oldestAllowed"/> counts as missing.
        /// </summary>
        public byte[]? Take(byte[] chainId, uint number, long oldestAllowed)
        {
            Chain? chain = Find(chainId);
            if (chain == null || !chain.Keys.TryGetValue(number, out Entry entry) || entry.StoredAt < oldestAllowed)
            {
                return null;
            }

            Unshare();
            chain = Find(chainId)!;
            chain.Keys.Remove(number);
            if (chain.Keys.Count == 0)
            {
                _chains.Remove(chain);
            }

            return [.. entry.Key];
        }

        /// <summary>Tells whether <see cref="Prune"/> would remove anything.</summary>
        public bool NeedsPruning(int maxCount, long oldestAllowed)
        {
            return Count > maxCount || _chains.Exists(chain => chain.Keys.Values.Any(entry => entry.StoredAt < oldestAllowed));
        }

        /// <summary>Drops keys that are too old, and then the oldest ones until at most <paramref name="maxCount"/> are left.</summary>
        public void Prune(int maxCount, long oldestAllowed)
        {
            if (!NeedsPruning(maxCount, oldestAllowed))
            {
                return;
            }

            Unshare();
            foreach (Chain chain in _chains)
            {
                foreach (uint number in chain.Keys.Where(pair => pair.Value.StoredAt < oldestAllowed).Select(pair => pair.Key).ToArray())
                {
                    Drop(chain, number);
                }
            }

            // Chains are in the order in which they were created, and numbers ascend within a chain.
            int excess = Count - maxCount;
            foreach (Chain chain in _chains)
            {
                while (excess > 0 && chain.Keys.Count > 0)
                {
                    Drop(chain, chain.Keys.Keys.First());
                    excess--;
                }
            }

            _chains.RemoveAll(chain => chain.Keys.Count == 0);
        }

        public IEnumerable<byte[]> Secrets()
        {
            return _chains.SelectMany(chain => chain.Keys.Values.Select(entry => entry.Key).Append(chain.Id));
        }

        public void Write(WireWriter writer)
        {
            writer.UInt32((uint)_chains.Count);
            foreach (Chain chain in _chains)
            {
                writer.Vector(chain.Id).UInt32((uint)chain.Keys.Count);
                foreach (KeyValuePair<uint, Entry> pair in chain.Keys)
                {
                    writer.UInt32(pair.Key).Vector(pair.Value.Key).Int64(pair.Value.StoredAt);
                }
            }
        }

        public static SkippedKeys Read(WireReader reader)
        {
            SkippedKeys result = new();
            int chainCount = reader.Count(8);
            for (int i = 0; i < chainCount; i++)
            {
                Chain chain = new(reader.Vector(), []);
                int keyCount = reader.Count(MinEncodedEntrySize);
                for (int j = 0; j < keyCount; j++)
                {
                    uint number = reader.UInt32();
                    chain.Keys[number] = new Entry(reader.Vector(), reader.Int64(), false);
                }

                result._chains.Add(chain);
            }

            return result;
        }

        /// <summary>
        /// Checks how far a chain has to move to reach <paramref name="until"/>, and stores the message keys on the way.
        /// </summary>
        /// <param name="next">The number of the next message of the chain.</param>
        /// <param name="until">The number that the chain has to reach.</param>
        /// <param name="maxSkip">The largest allowed distance.</param>
        /// <param name="advance">Moves the chain by one message and returns its key.</param>
        /// <param name="store">Stores the key of a message.</param>
        public static void Skip(uint next, uint until, int maxSkip, Func<byte[]> advance, Action<uint, byte[]> store)
        {
            if (until <= next)
            {
                return;
            }

            if (until - next > (uint)maxSkip)
            {
                throw new ProtocolException(CryptoErrorCode.TooManySkippedMessages, $"{until - next} messages were skipped, which is more than the configured maximum.");
            }

            for (uint number = next; number < until; number++)
            {
                store(number, advance());
            }
        }

        private Chain? Find(byte[] chainId)
        {
            return _chains.Find(chain => CryptoHelpers.ConstantTimeEquals(chain.Id, chainId));
        }

        private static void Drop(Chain chain, uint number)
        {
            // Other clones may still need a key from before. It is wiped when their state is replaced.
            if (chain.Keys.Remove(number, out Entry entry) && entry.IsOwned)
            {
                CryptoHelpers.SecureClear(entry.Key);
            }
        }

        private void Unshare()
        {
            if (_shared)
            {
                _chains =
                [
                    .. _chains.Select(chain => new Chain(
                        chain.Id,
                        new SortedDictionary<uint, Entry>(chain.Keys.ToDictionary(pair => pair.Key, pair => pair.Value with { IsOwned = false })))),
                ];
                _shared = false;
            }
        }

        private sealed record Chain(byte[] Id, SortedDictionary<uint, Entry> Keys);

        /// <summary>A message key. It is owned when this instance added it, so no other clone can use it.</summary>
        private readonly record struct Entry(byte[] Key, long StoredAt, bool IsOwned);
    }
}
#endif
