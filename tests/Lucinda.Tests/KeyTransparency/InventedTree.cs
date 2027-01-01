// <copyright file="InventedTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using System.Security.Cryptography;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>
    /// Proves things about a log that does not exist. It continues the real one, and everything that nobody inspects is random. So it can have any size, and costs nothing.
    /// </summary>
    internal sealed class InventedTree : CombinedTree
    {
        private readonly TransparencyNetwork _network;
        private readonly ulong _known;
        private readonly ulong _time;
        private readonly SortedSet<ulong> _invented = [];
        private readonly HashSet<ulong> _proven = [];
        private readonly List<PrefixProof> _proofs = [];
        private readonly PrefixNode _tree;
        private readonly byte[] _signatureKey;
        private readonly byte[] _vrfKey;
        private readonly string _label;
        private readonly uint _version;

        private InventedTree(TransparencyNetwork network, string label, byte[] commitment, ulong known, ulong size, DateTimeOffset time)
            : base(network.Log.Configuration, size, known)
        {
            _network = network;
            _known = known;
            _time = (ulong)time.ToUnixTimeMilliseconds();
            _label = label;
            _version = (uint)network.Log.GetOrCreateLabel(label).Versions.Count;

            // The operator has the keys of the log.
            WireReader keys = new(network.Log.ExportKeys());
            keys.Byte();
            keys.Opaque(2);
            _signatureKey = keys.Opaque(1);
            _vrfKey = keys.Opaque(1);
            _tree = PrefixTree.Insert(network.Log.Data.CurrentPrefixTree, new PrefixLeaf(Evaluate(_version).Key, commitment));
        }

        /// <summary>Creates a credential for a wrong value. Every user accepts its signature.</summary>
        public static byte[] CreateCredential(TransparencyNetwork network, string label, string value, ulong position, ulong size, DateTimeOffset time)
        {
            TransparencyConfiguration configuration = network.Log.Configuration;
            byte[] opening = RandomNumberGenerator.GetBytes(SuiteAlgorithms.OpeningSize);
            LabelValue wrong = new(TransparencyNetwork.Bytes(value), []);
            LabelData data = network.Log.GetOrCreateLabel(label);
            InventedTree tree = new(network, label, wrong.Commit(configuration, opening, label, (uint)data.Versions.Count), position + 1, size, time);
            tree.UpdateView();
            tree.SearchGreatest(tree._version);
            (CombinedTreeProof proof, byte[] root) = tree.Build();
            TreeHead head = new(size, configuration.Algorithms.Signature.Sign(tree._signatureKey, TreeHead.GetSignedData(configuration, size, root)));
            BinaryLadderStep[] steps =
                [.. BinaryLadder.GetVersions(tree._version).Select(version => new BinaryLadderStep(tree.Evaluate(version).Proof, version < tree._version ? data.Versions[(int)version].Commitment : null))];
            Credential credential = new(label, tree._version, opening, wrong, steps, position, null, head, proof);
            return WireWriter.Write(writer => credential.Write(writer, configuration));
        }

        protected override ulong GetTimestamp(ulong entry)
        {
            if (entry < _known)
            {
                return _network.Log.Data.GetEntry(entry).Timestamp;
            }

            _invented.Add(entry);
            return _time;
        }

        protected override ILookups BeginLookups(ulong entry)
        {
            return new Lookups(this, entry);
        }

        private (byte[] Proof, byte[] Key) Evaluate(uint version)
        {
            return Configuration.Algorithms.Evaluate(_vrfKey, LabelValue.GetVrfInput(_label, version));
        }

        private (CombinedTreeProof Proof, byte[] Root) Build()
        {
            List<byte[]> elements = [];
            byte[] prefixRoot = PrefixTree.GetValue(_tree);
            LogTreeProof proof = new(
                Size,
                _known,
                _network.Log.Data.Tree.GetFullSubtreeValues(_known),
                _invented.ToDictionary(entry => entry, _ => new LogEntry(_time, prefixRoot).GetValue()),
                null,
                _ =>
                {
                    elements.Add(RandomNumberGenerator.GetBytes(32));
                    return elements[^1];
                });
            byte[] root = LogTree.ComputeRoot(Size, proof.GetFullSubtreeValues(Size));
            return (new CombinedTreeProof([.. _invented.Select(_ => _time)], [.. _proofs], [.. _invented.Except(_proven).Select(_ => prefixRoot)], [.. elements]), root);
        }

        private sealed class Lookups(InventedTree tree, ulong entry) : ILookups
        {
            private readonly List<byte[]> _keys = [];

            public bool Next(uint version)
            {
                _keys.Add(tree.Evaluate(version).Key);
                return version <= tree._version;
            }

            public void End()
            {
                tree._proofs.Add(PrefixTree.Prove(tree._tree, _keys));
                tree._proven.Add(entry);
            }
        }
    }
}
