// <copyright file="PrefixProof.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>A leaf of a prefix tree: the output of the verifiable random function, and the commitment to the value.</summary>
    internal sealed class PrefixLeaf(byte[] vrfOutput, byte[] commitment)
    {
        public const int Size = 2 * SuiteAlgorithms.HashSize;

        public byte[] VrfOutput { get; } = vrfOutput;

        public byte[] Commitment { get; } = commitment;

        public static PrefixLeaf Read(WireReader reader)
        {
            return new PrefixLeaf(reader.Raw(SuiteAlgorithms.HashSize), reader.Raw(SuiteAlgorithms.HashSize));
        }

        public void Write(WireWriter writer)
        {
            writer.Raw(VrfOutput).Raw(Commitment);
        }
    }

    internal enum PrefixSearchResultType : byte
    {
        Inclusion = 1,
        NonInclusionLeaf = 2,
        NonInclusionParent = 3,
    }

    /// <summary>Where a search in a prefix tree has ended.</summary>
    internal sealed class PrefixSearchResult(PrefixSearchResultType type, PrefixLeaf? leaf, byte depth)
    {
        public PrefixSearchResultType Type { get; } = type;

        /// <summary>Gets the leaf with another key that the search has found instead.</summary>
        public PrefixLeaf? Leaf { get; } = leaf;

        public byte Depth { get; } = depth;

        public static PrefixSearchResult Read(WireReader reader)
        {
            PrefixSearchResultType type = (PrefixSearchResultType)reader.Byte();
            PrefixLeaf? leaf = type switch
            {
                PrefixSearchResultType.NonInclusionLeaf => PrefixLeaf.Read(reader),
                PrefixSearchResultType.Inclusion or PrefixSearchResultType.NonInclusionParent => null,
                _ => throw TransparencyException.Malformed("The type of a search result is unknown."),
            };
            return new PrefixSearchResult(type, leaf, reader.Byte());
        }

        public void Write(WireWriter writer)
        {
            writer.Byte((byte)Type);
            Leaf?.Write(writer);
            writer.Byte(Depth);
        }
    }

    /// <summary>A proof for several searches in one prefix tree, section 12.2.</summary>
    internal sealed class PrefixProof(PrefixSearchResult[] results, byte[][] elements)
    {
        public const int MinimumSize = 8;

        public PrefixSearchResult[] Results { get; } = results;

        /// <summary>Gets the values of the nodes beside the paths, from left to right.</summary>
        public byte[][] Elements { get; } = elements;

        public static PrefixProof Read(WireReader reader)
        {
            return new PrefixProof(
                reader.Vector(4, 2, PrefixSearchResult.Read),
                reader.Vector(4, SuiteAlgorithms.HashSize, item => item.Raw(SuiteAlgorithms.HashSize)));
        }

        public void Write(WireWriter writer)
        {
            writer.Vector(Results, 4, (item, result) => result.Write(item))
                .Vector(Elements, 4, (item, element) => item.Raw(element));
        }
    }
}
