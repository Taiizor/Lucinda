// <copyright file="TestLog.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using System.Globalization;
using System.Text;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>A log without signatures, with one label whose keys are simple hashes. Its entries can contain anything.</summary>
    internal sealed class TestLog(int window, int? lifetime = null)
    {
        private int _others;

        public LogData Data { get; } = new();

        /// <summary>Gets or sets the newest version, or -1.</summary>
        public int Greatest { get; private set; } = -1;

        public TransparencyConfiguration Configuration { get; } = new()
        {
            ReasonableMonitoringWindow = TimeSpan.FromMilliseconds(window),
            MaximumLifetime = lifetime is int milliseconds ? TimeSpan.FromMilliseconds(milliseconds) : null,
        };

        /// <summary>Adds an entry with new versions, or one that removes versions.</summary>
        public void Append(ulong timestamp, int newVersions = 0, int removedVersions = 0)
        {
            PrefixNode tree = PrefixTree.Insert(Data.CurrentPrefixTree, new PrefixLeaf(Hash("other " + _others++), Hash("")));
            for (; newVersions > 0; newVersions--)
            {
                Greatest++;
                tree = PrefixTree.Insert(tree, new PrefixLeaf(GetKey((uint)Greatest), GetCommitment((uint)Greatest)));
            }

            for (; removedVersions > 0; removedVersions--)
            {
                tree = PrefixTree.Remove(tree, GetKey((uint)Greatest))!;
                Greatest--;
            }

            Data.Append(timestamp, tree);
        }

        public CombinedTreeProver Prove(ulong? previousSize, bool isHostile = false)
        {
            return isHostile
                ? new HostileProver(Configuration, Data, previousSize, IsIncluded)
                : new CombinedTreeProver(Configuration, Data, previousSize, GetKey, IsIncluded);
        }

        public CombinedTreeVerifier Verify(ulong? previousSize, CombinedTreeProof proof)
        {
            RetainedTree? retained = previousSize is ulong size
                ? new(size, Data.Tree.GetFullSubtreeValues(size), [.. ImplicitSearchTree.GetFrontier(size).Select(Data.GetEntry)])
                : null;
            return new CombinedTreeVerifier(
                Configuration, Data.Size, retained, proof, Enumerable.Range(0, 20).ToDictionary(item => (uint)item, item => new VersionData(GetKey((uint)item), GetCommitment((uint)item))));
        }

        public bool IsIncluded(ulong entry, uint version)
        {
            return PrefixTree.Prove(Data.GetPrefixTree(entry), [GetKey(version)]).Results[0].Type == PrefixSearchResultType.Inclusion;
        }

        public static byte[] GetKey(uint version)
        {
            return Hash("version " + version.ToString(CultureInfo.InvariantCulture));
        }

        public static byte[] GetCommitment(uint version)
        {
            return Hash("commitment " + version.ToString(CultureInfo.InvariantCulture));
        }

        private static byte[] Hash(string value)
        {
            return SuiteAlgorithms.Hash(Encoding.UTF8.GetBytes(value));
        }

        /// <summary>
        /// Knows that it lies. Its proofs show what the log really contains, and have exactly the parts that a user reads. Only the last check can reject them.
        /// </summary>
        private sealed class HostileProver(TransparencyConfiguration configuration, LogData log, ulong? previousSize, Func<ulong, uint, bool> isIncluded)
            : CombinedTreeProver(configuration, log, previousSize, GetKey, isIncluded)
        {
            protected override void Reject(string message, CryptoErrorCode code)
            {
            }
        }
    }
}
