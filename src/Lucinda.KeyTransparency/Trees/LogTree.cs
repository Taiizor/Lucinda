// <copyright file="LogTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using System.Numerics;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>A part of the log tree that has 2^n leaves.</summary>
    internal readonly record struct Subtree(ulong Start, ulong Size)
    {
        public Subtree Left => new(Start, Size / 2);

        public Subtree Right => new(Start + (Size / 2), Size / 2);

        /// <summary>Determines whether a tree with this number of leaves ends inside of this part.</summary>
        public bool IsCutBy(ulong? size)
        {
            return size > Start && size < Start + Size;
        }
    }

    /// <summary>The tree that makes the log append-only, sections 3.2 and 11.8.</summary>
    internal sealed class LogTree
    {
        // The values of the subtrees with 2^level leaves.
        private readonly List<List<byte[]>> _levels = [];

        public ulong Size => _levels.Count == 0 ? 0 : (ulong)_levels[0].Count;

        /// <summary>Returns the largest subtrees that a tree consists of, from left to right.</summary>
        public static List<Subtree> GetFullSubtrees(ulong size)
        {
            List<Subtree> subtrees = [];
            ulong start = 0;
            while (start < size)
            {
                Subtree subtree = new(start, 1UL << BitOperations.Log2(size - start));
                subtrees.Add(subtree);
                start += subtree.Size;
            }

            return subtrees;
        }

        public static byte[] HashParent(byte[] left, bool isLeftLeaf, byte[] right, bool isRightLeaf)
        {
            return SuiteAlgorithms.Hash([(byte)(isLeftLeaf ? 0 : 1)], left, [(byte)(isRightLeaf ? 0 : 1)], right);
        }

        /// <summary>Computes the root from the values of the full subtrees.</summary>
        public static byte[] ComputeRoot(ulong size, IReadOnlyList<byte[]> values)
        {
            List<Subtree> subtrees = GetFullSubtrees(size);
            byte[] root = values[^1];
            bool isLeaf = subtrees[^1].Size == 1;
            for (int i = subtrees.Count - 2; i >= 0; i--)
            {
                root = HashParent(values[i], subtrees[i].Size == 1, root, isLeaf);
                isLeaf = false;
            }

            return root;
        }

        public void Append(byte[] leaf)
        {
            byte[] value = leaf;
            for (int level = 0; ; level++)
            {
                if (_levels.Count == level)
                {
                    _levels.Add([]);
                }

                _levels[level].Add(value);
                if (_levels[level].Count % 2 == 1)
                {
                    return;
                }

                value = HashParent(_levels[level][^2], level == 0, value, level == 0);
            }
        }

        public byte[] GetValue(Subtree subtree)
        {
            return _levels[BitOperations.Log2(subtree.Size)][(int)(subtree.Start / subtree.Size)];
        }

        public byte[][] GetFullSubtreeValues(ulong size)
        {
            return [.. GetFullSubtrees(size).Select(GetValue)];
        }
    }

    /// <summary>
    /// A batch proof of the log tree, section 12.1. The log and the user walk through the tree in the same way: the log writes down the values that the user cannot know, and the
    /// user reads them.
    /// </summary>
    internal sealed class LogTreeProof
    {
        private readonly Dictionary<Subtree, byte[]> _values = [];
        private readonly Dictionary<Subtree, byte[]> _retained = [];
        private readonly IReadOnlyDictionary<ulong, byte[]> _leaves;
        private readonly ulong?[] _cuts;
        private readonly Func<Subtree, byte[]> _getElement;

        /// <summary>Initializes a new instance of the <see cref="LogTreeProof"/> class.</summary>
        /// <param name="size">The number of entries of the log.</param>
        /// <param name="previousSize">The number of entries when the user saw the log before.</param>
        /// <param name="retained">The values of the full subtrees that the user has kept from this time.</param>
        /// <param name="leaves">The values of the leaves that are proven to be in the log.</param>
        /// <param name="auditorSize">The number of entries that an auditor has seen, if the root at this time is needed.</param>
        /// <param name="getElement">Returns the value of a subtree from the proof.</param>
        public LogTreeProof(
            ulong size, ulong? previousSize, IReadOnlyList<byte[]> retained, IReadOnlyDictionary<ulong, byte[]> leaves, ulong? auditorSize, Func<Subtree, byte[]> getElement)
        {
            _leaves = leaves;
            _cuts = [previousSize, auditorSize];
            _getElement = getElement;
            foreach ((Subtree subtree, byte[] value) in LogTree.GetFullSubtrees(previousSize ?? 0).Zip(retained))
            {
                _retained[subtree] = value;
            }

            foreach (Subtree subtree in LogTree.GetFullSubtrees(size))
            {
                Compute(subtree);
            }
        }

        /// <summary>Returns the values of the full subtrees that the log had with another size. This must be the size of a tree whose last entry is proven to be in the log.</summary>
        public byte[][] GetFullSubtreeValues(ulong size)
        {
            return [.. LogTree.GetFullSubtrees(size).Select(subtree => _values.TryGetValue(subtree, out byte[]? value) ? value : _retained[subtree])];
        }

        private byte[] Compute(Subtree subtree)
        {
            bool isRetained = _retained.TryGetValue(subtree, out byte[]? retained);
            byte[] value;
            if (subtree.Size > 1 && (Array.Exists(_cuts, subtree.IsCutBy) || _leaves.Keys.Any(leaf => leaf >= subtree.Start && leaf < subtree.Start + subtree.Size)))
            {
                bool isLeaf = subtree.Size == 2;
                byte[] left = Compute(subtree.Left);
                value = LogTree.HashParent(left, isLeaf, Compute(subtree.Right), isLeaf);
            }
            else if (subtree.Size == 1 && _leaves.TryGetValue(subtree.Start, out byte[]? leaf))
            {
                value = leaf;
            }
            else
            {
                value = retained ?? _getElement(subtree);
            }

            if (isRetained && !value.AsSpan().SequenceEqual(retained))
            {
                throw TransparencyException.Invalid("The log has changed an entry that it has shown before.");
            }

            _values[subtree] = value;
            return value;
        }
    }
}
