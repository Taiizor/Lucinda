// <copyright file="RetainedTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>What a user keeps of a log, section 4.2. This is enough to recognize whether a later state of the log continues this one.</summary>
    internal sealed class RetainedTree(ulong size, byte[][] subtrees, LogEntry[] frontier)
    {
        public ulong Size { get; } = size;

        /// <summary>Gets the values of the full subtrees.</summary>
        public byte[][] Subtrees { get; } = subtrees;

        /// <summary>Gets the entries on the frontier.</summary>
        public LogEntry[] Frontier { get; } = frontier;

        public byte[] Root => LogTree.ComputeRoot(Size, Subtrees);

        /// <summary>Returns the state after one more entry.</summary>
        public static RetainedTree Append(RetainedTree? tree, LogEntry entry)
        {
            ulong size = tree?.Size ?? 0;
            List<(Subtree Subtree, byte[] Value)> subtrees = [.. LogTree.GetFullSubtrees(size).Zip(tree?.Subtrees ?? []), (new Subtree(size, 1), entry.GetValue())];
            while (subtrees.Count > 1 && subtrees[^1].Subtree.Size == subtrees[^2].Subtree.Size)
            {
                bool isLeaf = subtrees[^1].Subtree.Size == 1;
                byte[] value = LogTree.HashParent(subtrees[^2].Value, isLeaf, subtrees[^1].Value, isLeaf);
                subtrees[^2] = (new Subtree(subtrees[^2].Subtree.Start, 2 * subtrees[^1].Subtree.Size), value);
                subtrees.RemoveAt(subtrees.Count - 1);
            }

            // The new frontier consists of entries of the old one, and of the new entry.
            int count = ImplicitSearchTree.GetFrontier(size + 1).Count - 1;
            return new RetainedTree(size + 1, [.. subtrees.Select(item => item.Value)], [.. (tree?.Frontier ?? []).Take(count), entry]);
        }

        public static RetainedTree Read(WireReader reader)
        {
            ulong size = reader.UInt64();
            if (size is 0 or > ImplicitSearchTree.MaximumSize)
            {
                throw TransparencyException.Malformed("The size of the log is invalid.");
            }

            return new RetainedTree(
                size,
                [.. LogTree.GetFullSubtrees(size).Select(_ => reader.Raw(SuiteAlgorithms.HashSize))],
                [.. ImplicitSearchTree.GetFrontier(size).Select(_ => LogEntry.Read(reader))]);
        }

        public void Write(WireWriter writer)
        {
            writer.UInt64(Size);
            foreach (byte[] subtree in Subtrees)
            {
                writer.Raw(subtree);
            }

            foreach (LogEntry entry in Frontier)
            {
                entry.Write(writer);
            }
        }
    }
}
