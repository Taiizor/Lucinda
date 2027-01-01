// <copyright file="ImplicitSearchTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using System.Numerics;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>The binary search tree over the entries of the log, section 4.1 and appendix A. It results from their number alone.</summary>
    internal static class ImplicitSearchTree
    {
        /// <summary>Larger logs are rejected, so that no calculation with positions can overflow.</summary>
        public const ulong MaximumSize = 1UL << 62;

        public static ulong Root(ulong size)
        {
            return (1UL << BitOperations.Log2(size)) - 1;
        }

        public static bool HasLeft(ulong entry)
        {
            return (entry & 1) == 1;
        }

        public static ulong Left(ulong entry)
        {
            return entry ^ (1UL << (Level(entry) - 1));
        }

        public static bool HasRight(ulong entry, ulong size)
        {
            return (entry & 1) == 1 && entry < size - 1;
        }

        public static ulong Right(ulong entry, ulong size)
        {
            entry ^= 3UL << (Level(entry) - 1);
            while (entry >= size)
            {
                entry = Left(entry);
            }

            return entry;
        }

        /// <summary>Returns the root, its right child, and so on until the last entry.</summary>
        public static List<ulong> GetFrontier(ulong size)
        {
            return [.. GetAncestors(size - 1, size), size - 1];
        }

        /// <summary>Returns the path from the root to the parent of an entry. The draft calls the reverse of it the direct path.</summary>
        public static List<ulong> GetAncestors(ulong entry, ulong size)
        {
            if (entry >= size)
            {
                // The loop would never end.
                throw TransparencyException.Invalid("An entry is outside of the log.");
            }

            List<ulong> ancestors = [];
            for (ulong current = Root(size); current != entry; current = entry < current ? Left(current) : Right(current, size))
            {
                ancestors.Add(current);
            }

            return ancestors;
        }

        private static int Level(ulong entry)
        {
            return BitOperations.TrailingZeroCount(~entry);
        }
    }
}
