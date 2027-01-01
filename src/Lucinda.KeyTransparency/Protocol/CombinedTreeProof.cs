// <copyright file="CombinedTreeProof.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>Everything that the algorithms of section 12.3 ask for, in the order in which they do. It does not say to which entry of the log a value belongs.</summary>
    internal sealed class CombinedTreeProof(ulong[] timestamps, PrefixProof[] prefixProofs, byte[][] prefixRoots, byte[][] inclusion)
    {
        public ulong[] Timestamps { get; } = timestamps;

        public PrefixProof[] PrefixProofs { get; } = prefixProofs;

        /// <summary>Gets the roots of the prefix trees of the entries that have a timestamp, but no proof.</summary>
        public byte[][] PrefixRoots { get; } = prefixRoots;

        /// <summary>Gets the values of the nodes of the log tree that are needed to compute its root.</summary>
        public byte[][] Inclusion { get; } = inclusion;

        public static CombinedTreeProof Read(WireReader reader)
        {
            return new CombinedTreeProof(
                reader.Vector(1, sizeof(ulong), item => item.UInt64()),
                reader.Vector(1, PrefixProof.MinimumSize, PrefixProof.Read),
                reader.Vector(1, SuiteAlgorithms.HashSize, item => item.Raw(SuiteAlgorithms.HashSize)),
                reader.Vector(2, SuiteAlgorithms.HashSize, item => item.Raw(SuiteAlgorithms.HashSize)));
        }

        public void Write(WireWriter writer)
        {
            writer.Vector(Timestamps, 1, (item, timestamp) => item.UInt64(timestamp))
                .Vector(PrefixProofs, 1, (item, proof) => proof.Write(item))
                .Vector(PrefixRoots, 1, (item, root) => item.Raw(root))
                .Vector(Inclusion, 2, (item, element) => item.Raw(element));
        }
    }
}
