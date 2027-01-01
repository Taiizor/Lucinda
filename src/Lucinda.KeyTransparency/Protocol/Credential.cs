// <copyright file="Credential.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>A search result that users send to each other, section 14.</summary>
    /// <param name="Label">The label.</param>
    /// <param name="Version">The newest version.</param>
    /// <param name="Opening">The opening of the commitment.</param>
    /// <param name="Value">The value.</param>
    /// <param name="BinaryLadder">The versions of the label that the proof looks up.</param>
    /// <param name="Position">A recent distinguished entry, which both users know.</param>
    /// <param name="Distinguished">The lookups in this entry, if it has the version. The credential is then of the type <c>standard</c>.</param>
    /// <param name="Head">A newer state of the log. The credential is then of the type <c>provisional</c>.</param>
    /// <param name="Search">The search in the newer state.</param>
    internal sealed record Credential(
        string Label,
        uint Version,
        byte[] Opening,
        LabelValue Value,
        BinaryLadderStep[] BinaryLadder,
        ulong Position,
        PrefixProof? Distinguished,
        TreeHead? Head,
        CombinedTreeProof? Search)
    {
        private const byte Standard = 1;
        private const byte Provisional = 2;

        public static Credential Read(WireReader reader, TransparencyConfiguration configuration)
        {
            Credential common = new(
                TransparencyRequest.ReadLabel(reader),
                reader.UInt32(),
                reader.Raw(SuiteAlgorithms.OpeningSize),
                LabelValue.Read(reader, configuration),
                BinaryLadderStep.ReadAll(reader, 1, configuration),
                reader.UInt64(),
                null,
                null,
                null);
            return reader.Byte() switch
            {
                Standard => common with { Distinguished = PrefixProof.Read(reader) },
                Provisional => common with { Head = TreeHead.Read(reader), Search = CombinedTreeProof.Read(reader) },
                _ => throw TransparencyException.Malformed("The type of a credential is unknown."),
            };
        }

        public void Write(WireWriter writer, TransparencyConfiguration configuration)
        {
            writer.Opaque(LabelValue.Encode(Label), 1).UInt32(Version).Raw(Opening);
            Value.Write(writer, configuration);
            BinaryLadderStep.WriteAll(writer, 1, BinaryLadder);
            writer.UInt64(Position).Byte(Distinguished != null ? Standard : Provisional);
            Distinguished?.Write(writer);
            Head?.Write(writer);
            Search?.Write(writer);
        }
    }
}
