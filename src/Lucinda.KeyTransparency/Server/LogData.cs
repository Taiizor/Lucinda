// <copyright file="LogData.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;

namespace Lucinda.KeyTransparency.Server
{
    /// <summary>The entries of a log, with the prefix tree that belongs to each.</summary>
    internal sealed class LogData
    {
        private readonly List<(LogEntry Entry, PrefixNode? PrefixTree, PrefixLeaf[] Added)> _entries = [];

        public LogTree Tree { get; } = new();

        public ulong Size => (ulong)_entries.Count;

        /// <summary>Gets the prefix tree of the newest entry.</summary>
        public PrefixNode? CurrentPrefixTree => _entries.Count == 0 ? null : _entries[^1].PrefixTree;

        public LogEntry GetEntry(ulong position)
        {
            return _entries[(int)position].Entry;
        }

        public PrefixNode? GetPrefixTree(ulong position)
        {
            return _entries[(int)position].PrefixTree;
        }

        /// <summary>Returns the leaves that an entry has added to the prefix tree.</summary>
        public PrefixLeaf[] GetAddedLeaves(ulong position)
        {
            return _entries[(int)position].Added;
        }

        public void Append(ulong timestamp, PrefixNode? prefixTree, PrefixLeaf[]? added = null)
        {
            LogEntry entry = new(timestamp, PrefixTree.GetValue(prefixTree));
            _entries.Add((entry, prefixTree, added ?? []));
            Tree.Append(entry.GetValue());
        }
    }
}
