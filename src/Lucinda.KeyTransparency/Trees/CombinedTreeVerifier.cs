// <copyright file="CombinedTreeVerifier.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>What a user knows about a version of a label.</summary>
    /// <param name="Key">The output of the verifiable random function, which is the key in the prefix tree.</param>
    /// <param name="Commitment">The commitment to the value, if the log says that the version exists.</param>
    /// <param name="IsProven">Whether the log has proven that it contains the commitment. An answer can also have commitments that its proof does not need.</param>
    internal sealed record VersionData(byte[] Key, byte[]? Commitment, bool IsProven = false);

    /// <summary>Runs the algorithms with a proof. Nothing is proven before <see cref="Finish"/> has returned, and the signature of its root was verified.</summary>
    internal sealed class CombinedTreeVerifier : CombinedTree
    {
        private readonly RetainedTree? _retained;
        private readonly CombinedTreeProof _proof;
        private readonly IReadOnlyDictionary<uint, VersionData> _versions;
        private readonly SortedDictionary<ulong, Entry> _entries = [];
        private readonly HashSet<uint> _provenVersions = [];
        private int _usedTimestamps;
        private int _usedProofs;

        /// <summary>Initializes a new instance of the <see cref="CombinedTreeVerifier"/> class.</summary>
        /// <param name="configuration">The configuration of the log.</param>
        /// <param name="size">The claimed number of entries.</param>
        /// <param name="retained">What the user has kept of the log.</param>
        /// <param name="proof">The proof.</param>
        /// <param name="versions">What the user knows about the versions that the algorithms look up.</param>
        public CombinedTreeVerifier(
            TransparencyConfiguration configuration, ulong size, RetainedTree? retained, CombinedTreeProof proof, IReadOnlyDictionary<uint, VersionData> versions)
            : base(configuration, size, retained?.Size)
        {
            _retained = retained;
            _proof = proof;
            _versions = versions;
            if (retained != null)
            {
                foreach ((ulong position, LogEntry entry) in ImplicitSearchTree.GetFrontier(retained.Size).Zip(retained.Frontier))
                {
                    _entries.Add(position, new Entry(entry.Timestamp, isRetained: true) { PrefixRoot = entry.PrefixRoot });
                }
            }
        }

        /// <summary>Gets a value indicating whether all proofs of prefix trees are used.</summary>
        public bool HasNoMoreProofs => _usedProofs == _proof.PrefixProofs.Length;

        /// <summary>Verifies that the proof contains nothing else, and computes the log tree.</summary>
        /// <param name="auditorSize">The number of entries that the auditor has seen.</param>
        public VerifiedTree Finish(ulong? auditorSize)
        {
            int usedRoots = 0;
            foreach (Entry entry in _entries.Values.Where(entry => entry.PrefixRoot == null))
            {
                entry.PrefixRoot = usedRoots < _proof.PrefixRoots.Length ? _proof.PrefixRoots[usedRoots++] : throw Incomplete();
            }

            int usedElements = 0;
            LogTreeProof tree = new(
                Size,
                PreviousSize,
                _retained?.Subtrees ?? [],
                _entries.Where(item => !item.Value.IsRetained).ToDictionary(item => item.Key, item => item.Value.ToLogEntry().GetValue()),
                auditorSize,
                _ => usedElements < _proof.Inclusion.Length ? _proof.Inclusion[usedElements++] : throw Incomplete());
            return _usedTimestamps == _proof.Timestamps.Length && HasNoMoreProofs && usedRoots == _proof.PrefixRoots.Length && usedElements == _proof.Inclusion.Length
                ? new VerifiedTree(tree, _entries.ToDictionary(item => item.Key, item => item.Value.ToLogEntry()), _provenVersions)
                : throw TransparencyException.Invalid("The proof contains more than it should.");
        }

        protected override ulong GetTimestamp(ulong entry)
        {
            if (_entries.TryGetValue(entry, out Entry? known))
            {
                return known.Timestamp;
            }

            if (_usedTimestamps == _proof.Timestamps.Length)
            {
                throw Incomplete();
            }

            ulong timestamp = _proof.Timestamps[_usedTimestamps++];
            if (_entries.Any(item => item.Key < entry ? item.Value.Timestamp > timestamp : item.Value.Timestamp < timestamp))
            {
                throw TransparencyException.Invalid("The timestamps of the log are not in order.");
            }

            _entries.Add(entry, new Entry(timestamp, isRetained: false));
            return timestamp;
        }

        protected override ILookups BeginLookups(ulong entry)
        {
            return HasNoMoreProofs ? throw Incomplete() : new Lookups(this, entry, _proof.PrefixProofs[_usedProofs++]);
        }

        private static TransparencyException Incomplete()
        {
            return TransparencyException.Invalid("The proof is incomplete.");
        }

        private sealed class Entry(ulong timestamp, bool isRetained)
        {
            public ulong Timestamp { get; } = timestamp;

            /// <summary>Gets a value indicating whether the user knew the entry before, so that the proof does not show its inclusion.</summary>
            public bool IsRetained { get; } = isRetained;

            public byte[]? PrefixRoot { get; set; }

            public LogEntry ToLogEntry()
            {
                return new LogEntry(Timestamp, PrefixRoot!);
            }
        }

        private sealed class Lookups(CombinedTreeVerifier tree, ulong entry, PrefixProof proof) : ILookups
        {
            private readonly List<byte[]> _keys = [];
            private readonly List<byte[]?> _commitments = [];

            public bool Next(uint version)
            {
                if (_keys.Count == proof.Results.Length)
                {
                    throw Incomplete();
                }

                if (!tree._versions.TryGetValue(version, out VersionData? data))
                {
                    throw TransparencyException.Invalid("The proof needs a version of the label that the user does not know.");
                }

                bool isIncluded = proof.Results[_keys.Count].Type == PrefixSearchResultType.Inclusion;
                if (isIncluded)
                {
                    tree._provenVersions.Add(version);
                }

                _keys.Add(data.Key);
                _commitments.Add(data.Commitment);
                return isIncluded;
            }

            public void End()
            {
                byte[] root = PrefixTree.ComputeRoot(proof, _keys, _commitments);
                tree.GetTimestamp(entry);
                Entry data = tree._entries[entry];
                data.PrefixRoot ??= root;
                if (!data.PrefixRoot.AsSpan().SequenceEqual(root))
                {
                    throw TransparencyException.Invalid("Two proofs for the same entry of the log contradict each other.");
                }
            }
        }
    }

    /// <summary>The log tree after a proof was evaluated.</summary>
    internal sealed class VerifiedTree(LogTreeProof proof, IReadOnlyDictionary<ulong, LogEntry> entries, IReadOnlyCollection<uint> provenVersions)
    {
        /// <summary>Gets the versions of the label whose commitments the log contains.</summary>
        public IReadOnlyCollection<uint> ProvenVersions { get; } = provenVersions;

        /// <summary>Gets the entries whose content is known.</summary>
        public IReadOnlyDictionary<ulong, LogEntry> Entries { get; } = entries;

        /// <summary>Returns the root that the log had with some number of entries.</summary>
        public byte[] GetRoot(ulong size)
        {
            return LogTree.ComputeRoot(size, proof.GetFullSubtreeValues(size));
        }

        /// <summary>Returns what the user keeps of the log with some number of entries.</summary>
        public RetainedTree Retain(ulong size)
        {
            return new RetainedTree(size, proof.GetFullSubtreeValues(size), [.. ImplicitSearchTree.GetFrontier(size).Select(entry => Entries[entry])]);
        }
    }
}
