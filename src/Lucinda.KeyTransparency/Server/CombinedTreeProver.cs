// <copyright file="CombinedTreeProver.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;

namespace Lucinda.KeyTransparency.Server
{
    /// <summary>Runs the algorithms with the data of the log, and writes down what they ask for.</summary>
    /// <param name="configuration">The configuration of the log.</param>
    /// <param name="log">The log.</param>
    /// <param name="previousSize">The number of entries that the user has seen.</param>
    /// <param name="getKey">Returns the key of a version of the label in the prefix tree.</param>
    /// <param name="isIncluded">Returns whether an entry has a version of the label.</param>
    /// <param name="size">The number of entries that the proof is for, if this is not the whole log.</param>
    internal class CombinedTreeProver(
        TransparencyConfiguration configuration, LogData log, ulong? previousSize, Func<uint, byte[]> getKey, Func<ulong, uint, bool> isIncluded, ulong? size = null)
        : CombinedTree(configuration, size ?? log.Size, previousSize)
    {
        private readonly HashSet<ulong> _retained = previousSize is ulong previous ? [.. ImplicitSearchTree.GetFrontier(previous)] : [];
        private readonly HashSet<ulong> _entries = [];
        private readonly HashSet<ulong> _provenEntries = [];
        private readonly List<ulong> _timestamps = [];
        private readonly List<PrefixProof> _prefixProofs = [];

        public int ProofCount => _prefixProofs.Count;

        public CombinedTreeProof ToProof(ulong? auditorSize)
        {
            List<byte[]> elements = [];
            _ = new LogTreeProof(
                Size,
                PreviousSize,
                PreviousSize is ulong previous ? log.Tree.GetFullSubtreeValues(previous) : [],
                _entries.ToDictionary(entry => entry, entry => log.GetEntry(entry).GetValue()),
                auditorSize,
                subtree =>
                {
                    elements.Add(log.Tree.GetValue(subtree));
                    return elements[^1];
                });
            return new CombinedTreeProof(
                [.. _timestamps],
                [.. _prefixProofs],
                [.. _entries.Except(_provenEntries).OrderBy(entry => entry).Select(entry => log.GetEntry(entry).PrefixRoot)],
                [.. elements]);
        }

        protected override ulong GetTimestamp(ulong entry)
        {
            ulong timestamp = log.GetEntry(entry).Timestamp;
            if (!_retained.Contains(entry) && _entries.Add(entry))
            {
                _timestamps.Add(timestamp);
            }

            return timestamp;
        }

        protected override ILookups BeginLookups(ulong entry)
        {
            List<byte[]> keys = [];
            return new Lookups(
                version =>
                {
                    keys.Add(getKey(version));
                    return isIncluded(entry, version);
                },
                () =>
                {
                    _prefixProofs.Add(PrefixTree.Prove(log.GetPrefixTree(entry), keys));
                    _provenEntries.Add(entry);
                    GetTimestamp(entry);
                });
        }

        private sealed class Lookups(Func<uint, bool> next, Action end) : ILookups
        {
            public bool Next(uint version)
            {
                return next(version);
            }

            public void End()
            {
                end();
            }
        }
    }
}
