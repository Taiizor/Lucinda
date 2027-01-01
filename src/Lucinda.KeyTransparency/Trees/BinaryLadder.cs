// <copyright file="BinaryLadder.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>The versions whose lookup shows which version of a label is the greatest, section 5 and appendix B.</summary>
    internal static class BinaryLadder
    {
        /// <summary>Returns the versions in the order of the lookups, for the case that a version is the greatest.</summary>
        public static List<uint> GetVersions(uint greatest)
        {
            List<ulong> versions = [];
            ulong lower = 0;
            ulong upper;
            for (int exponent = 0; ; exponent++)
            {
                upper = (1UL << exponent) - 1;
                versions.Add(upper);
                if (upper > greatest)
                {
                    break;
                }

                lower = upper;
            }

            while (lower + 1 < upper)
            {
                ulong middle = (lower + upper) / 2;
                versions.Add(middle);
                if (middle <= greatest)
                {
                    lower = middle;
                }
                else
                {
                    upper = middle;
                }
            }

            return [.. versions.Where(version => version <= uint.MaxValue).Select(version => (uint)version)];
        }

        /// <summary>
        /// Returns the versions that a search for <paramref name="target"/> finds in an entry where <paramref name="greatest"/> is the greatest version, which is not greater than the target.
        /// </summary>
        public static HashSet<uint> GetInclusions(uint target, uint? greatest)
        {
            HashSet<uint> inclusions = [];
            foreach (uint version in GetVersions(target).Where(version => version <= target))
            {
                if (greatest == null || version > greatest)
                {
                    break;
                }

                inclusions.Add(version);
            }

            return inclusions;
        }
    }
}
