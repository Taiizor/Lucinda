// <copyright file="PrefixTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>A node of a prefix tree. Nodes never change, so that every entry of the log can keep its own version of the tree.</summary>
    internal abstract class PrefixNode(byte[] value)
    {
        public byte[] Value { get; } = value;
    }

    internal sealed class PrefixLeafNode(PrefixLeaf leaf) : PrefixNode(PrefixTree.HashLeaf(leaf))
    {
        public PrefixLeaf Leaf { get; } = leaf;
    }

    internal sealed class PrefixParentNode(PrefixNode? left, PrefixNode? right) : PrefixNode(PrefixTree.HashParent(PrefixTree.GetValue(left), PrefixTree.GetValue(right)))
    {
        public PrefixNode? Left { get; } = left;

        public PrefixNode? Right { get; } = right;
    }

    /// <summary>A part of a tree of which a proof shows only the value. It is a parent, or a leaf that does not matter.</summary>
    internal sealed class PrefixOpaqueNode(byte[] value) : PrefixNode(value)
    {
    }

    /// <summary>The tree that maps a version of a label to the commitment to its value, sections 3.3, 11.9 and 12.2. An empty tree is <c>null</c>.</summary>
    internal static class PrefixTree
    {
        private static readonly byte[] Missing = new byte[SuiteAlgorithms.HashSize];

        public static byte[] GetValue(PrefixNode? node)
        {
            return node?.Value ?? Missing;
        }

        public static byte[] HashLeaf(PrefixLeaf leaf)
        {
            return SuiteAlgorithms.Hash([2], leaf.VrfOutput, leaf.Commitment);
        }

        public static byte[] HashParent(byte[] left, byte[] right)
        {
            return SuiteAlgorithms.Hash([3], left, right);
        }

        /// <summary>Returns the tree with another leaf.</summary>
        public static PrefixNode Insert(PrefixNode? node, PrefixLeaf leaf, int depth = 0)
        {
            switch (node)
            {
                case null:
                    return new PrefixLeafNode(leaf);
                case PrefixParentNode parent:
                    return GetBit(leaf.VrfOutput, depth)
                        ? new PrefixParentNode(parent.Left, Insert(parent.Right, leaf, depth + 1))
                        : new PrefixParentNode(Insert(parent.Left, leaf, depth + 1), parent.Right);
                case PrefixLeafNode existing:
                    if (existing.Leaf.VrfOutput.AsSpan().SequenceEqual(leaf.VrfOutput))
                    {
                        throw new InvalidOperationException("The prefix tree already has this leaf.");
                    }

                    // The two leaves get parents until the first bit in which their keys differ.
                    PrefixParentNode split = GetBit(existing.Leaf.VrfOutput, depth) ? new PrefixParentNode(null, existing) : new PrefixParentNode(existing, null);
                    return Insert(split, leaf, depth);
                default:
                    throw new InvalidOperationException("This part of the prefix tree is unknown.");
            }
        }

        /// <summary>Returns the tree without a leaf. A leaf that loses its sibling moves up, so that the tree looks as if the other leaf had never existed.</summary>
        public static PrefixNode? Remove(PrefixNode? node, byte[] key, int depth = 0)
        {
            switch (node)
            {
                case PrefixParentNode parent:
                    bool isRight = GetBit(key, depth);
                    PrefixNode? left = isRight ? parent.Left : Remove(parent.Left, key, depth + 1);
                    PrefixNode? right = isRight ? Remove(parent.Right, key, depth + 1) : parent.Right;
                    return (left, right) switch
                    {
                        (null, null or PrefixLeafNode) => right,
                        (PrefixLeafNode, null) => left,
                        _ => new PrefixParentNode(left, right),
                    };
                case PrefixLeafNode leaf when leaf.Leaf.VrfOutput.AsSpan().SequenceEqual(key):
                    return null;
                default:
                    throw new InvalidOperationException("The prefix tree does not have this leaf.");
            }
        }

        /// <summary>Returns a proof for the searches for some keys.</summary>
        public static PrefixProof Prove(PrefixNode? root, IReadOnlyList<byte[]> keys)
        {
            PrefixSearchResult[] results = new PrefixSearchResult[keys.Count];
            List<byte[]> elements = [];
            Prove(root, 0, [.. Enumerable.Range(0, keys.Count)]);
            return new PrefixProof(results, [.. elements]);

            void Prove(PrefixNode? node, byte depth, List<int> searches)
            {
                if (searches.Count == 0)
                {
                    elements.Add(GetValue(node));
                    return;
                }

                if (node is PrefixParentNode parent)
                {
                    Prove(parent.Left, (byte)(depth + 1), searches.FindAll(search => !GetBit(keys[search], depth)));
                    Prove(parent.Right, (byte)(depth + 1), searches.FindAll(search => GetBit(keys[search], depth)));
                    return;
                }

                foreach (int search in searches)
                {
                    results[search] = node is not PrefixLeafNode leaf
                        ? new PrefixSearchResult(PrefixSearchResultType.NonInclusionParent, null, depth)
                        : leaf.Leaf.VrfOutput.AsSpan().SequenceEqual(keys[search])
                            ? new PrefixSearchResult(PrefixSearchResultType.Inclusion, null, depth)
                            : new PrefixSearchResult(PrefixSearchResultType.NonInclusionLeaf, leaf.Leaf, depth);
                }
            }
        }

        /// <summary>Computes the value of the root from a proof.</summary>
        /// <param name="proof">The proof.</param>
        /// <param name="keys">The keys of the searches.</param>
        /// <param name="commitments">The commitments of the keys that the proof claims to be included.</param>
        public static byte[] ComputeRoot(PrefixProof proof, IReadOnlyList<byte[]> keys, IReadOnlyList<byte[]?> commitments)
        {
            return GetValue(Restore(proof, keys, commitments));
        }

        /// <summary>Returns the part of the tree that a proof shows. The parameters are those of <see cref="ComputeRoot"/>.</summary>
        public static PrefixNode? Restore(PrefixProof proof, IReadOnlyList<byte[]> keys, IReadOnlyList<byte[]?> commitments)
        {
            if (proof.Results.Length != keys.Count)
            {
                throw InvalidProof();
            }

            int used = 0;
            PrefixNode? root = Restore(0, [.. Enumerable.Range(0, keys.Count)]);
            return used == proof.Elements.Length ? root : throw InvalidProof();

            PrefixNode? Restore(int depth, List<int> searches)
            {
                if (searches.Count == 0)
                {
                    byte[] element = used < proof.Elements.Length ? proof.Elements[used++] : throw InvalidProof();
                    return element.AsSpan().SequenceEqual(Missing) ? null : new PrefixOpaqueNode(element);
                }

                if (searches.Exists(search => proof.Results[search].Depth == depth))
                {
                    // All searches that arrive here must have found the same.
                    PrefixNode? terminal = GetTerminal(searches[0], depth);
                    return searches.TrueForAll(search => proof.Results[search].Depth == depth && GetValue(GetTerminal(search, depth)).AsSpan().SequenceEqual(GetValue(terminal)))
                        ? terminal
                        : throw InvalidProof();
                }

                PrefixNode? left = Restore(depth + 1, searches.FindAll(search => !GetBit(keys[search], depth)));
                PrefixNode? right = Restore(depth + 1, searches.FindAll(search => GetBit(keys[search], depth)));
                return new PrefixParentNode(left, right);
            }

            PrefixNode? GetTerminal(int search, int depth)
            {
                PrefixSearchResult result = proof.Results[search];
                switch (result.Type)
                {
                    case PrefixSearchResultType.Inclusion:
                        return new PrefixLeafNode(new PrefixLeaf(keys[search], commitments[search] ?? throw InvalidProof()));
                    case PrefixSearchResultType.NonInclusionLeaf:
                        // A log could otherwise hide a version by showing the leaf of this version as another one, or a leaf that does not belong here.
                        int common = GetCommonPrefix(keys[search], result.Leaf!.VrfOutput);
                        return common >= depth && common < 8 * SuiteAlgorithms.HashSize ? new PrefixLeafNode(result.Leaf) : throw InvalidProof();
                    default:
                        return null;
                }
            }
        }

        public static bool GetBit(byte[] key, int index)
        {
            return (key[index / 8] & (0x80 >> (index % 8))) != 0;
        }

        /// <summary>Returns the number of bits that two keys have in common at the beginning.</summary>
        private static int GetCommonPrefix(byte[] first, byte[] second)
        {
            int length = 0;
            while (length < 8 * first.Length && GetBit(first, length) == GetBit(second, length))
            {
                length++;
            }

            return length;
        }

        private static TransparencyException InvalidProof()
        {
            return TransparencyException.Invalid("The proof for a prefix tree is invalid.");
        }
    }
}
