// <copyright file="Responses.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>What the log tells about one version of a label.</summary>
    /// <param name="proof">The proof of the verifiable random function.</param>
    /// <param name="commitment">The commitment to the value, for versions that exist and that the user does not compute it for.</param>
    internal sealed class BinaryLadderStep(byte[] proof, byte[]? commitment)
    {
        public byte[] Proof { get; } = proof;

        public byte[]? Commitment { get; } = commitment;

        public static BinaryLadderStep[] ReadAll(WireReader reader, int lengthSize, TransparencyConfiguration configuration)
        {
            int proofSize = configuration.Algorithms.Vrf.ProofSize;
            return reader.Vector(lengthSize, proofSize + 1, item => new BinaryLadderStep(item.Raw(proofSize), item.Optional(SuiteAlgorithms.HashSize)));
        }

        public static void WriteAll(WireWriter writer, int lengthSize, BinaryLadderStep[] steps)
        {
            writer.Vector(steps, lengthSize, (item, step) => item.Raw(step.Proof).Optional(step.Commitment));
        }
    }

    /// <summary>Section 13.1</summary>
    /// <param name="Head">The state of the log.</param>
    /// <param name="Version">The version, unless the request contained it.</param>
    /// <param name="Opening">The opening of the commitment.</param>
    /// <param name="Value">The value.</param>
    /// <param name="BinaryLadder">The versions of the label that the proof looks up.</param>
    /// <param name="Proof">The proof.</param>
    internal sealed record SearchResponse(
        FullTreeHead Head, uint? Version, byte[] Opening, LabelValue Value, BinaryLadderStep[] BinaryLadder, CombinedTreeProof Proof)
    {
        public static SearchResponse Read(WireReader reader, TransparencyConfiguration configuration, bool hasVersion)
        {
            return new SearchResponse(
                FullTreeHead.Read(reader, configuration),
                hasVersion ? reader.UInt32() : null,
                reader.Raw(SuiteAlgorithms.OpeningSize),
                LabelValue.Read(reader, configuration),
                BinaryLadderStep.ReadAll(reader, 1, configuration),
                CombinedTreeProof.Read(reader));
        }

        public void Write(WireWriter writer, TransparencyConfiguration configuration)
        {
            Head.Write(writer);
            if (Version is uint version)
            {
                writer.UInt32(version);
            }

            writer.Raw(Opening);
            Value.Write(writer, configuration);
            BinaryLadderStep.WriteAll(writer, 1, BinaryLadder);
            Proof.Write(writer);
        }
    }

    /// <summary>The answer to a user who monitors a label, or who asks for distinguished entries. Sections 13.2, 13.4 and 13.6.</summary>
    /// <param name="Head">The state of the log.</param>
    /// <param name="Proof">The proof.</param>
    internal sealed record ProofResponse(
        FullTreeHead Head, CombinedTreeProof Proof)
    {
        public static ProofResponse Read(WireReader reader, TransparencyConfiguration configuration)
        {
            return new ProofResponse(FullTreeHead.Read(reader, configuration), CombinedTreeProof.Read(reader));
        }

        public void Write(WireWriter writer)
        {
            Head.Write(writer);
            Proof.Write(writer);
        }
    }

    /// <summary>Section 13.3</summary>
    /// <param name="Head">The state of the log.</param>
    /// <param name="GreatestVersions">The greatest version in each inspected entry, until the label did not exist.</param>
    /// <param name="BinaryLadder">The versions of the label that the proof looks up.</param>
    /// <param name="Proof">The proof.</param>
    internal sealed record OwnerInitResponse(
        FullTreeHead Head, uint[] GreatestVersions, BinaryLadderStep[] BinaryLadder, CombinedTreeProof Proof)
    {
        public static OwnerInitResponse Read(WireReader reader, TransparencyConfiguration configuration)
        {
            return new OwnerInitResponse(
                FullTreeHead.Read(reader, configuration),
                reader.Vector(1, sizeof(uint), item => item.UInt32()),
                BinaryLadderStep.ReadAll(reader, 2, configuration),
                CombinedTreeProof.Read(reader));
        }

        public void Write(WireWriter writer)
        {
            Head.Write(writer);
            writer.Vector(GreatestVersions, 1, (item, version) => item.UInt32(version));
            BinaryLadderStep.WriteAll(writer, 2, BinaryLadder);
            Proof.Write(writer);
        }
    }

    /// <summary>Section 13.5</summary>
    /// <param name="Head">The state of the log.</param>
    /// <param name="Position">The entry that has added the versions.</param>
    /// <param name="SkippedVersions">The number of versions without a value, see section 15.1.</param>
    /// <param name="Values">The values, if they are not those of the request.</param>
    /// <param name="Info">The opening and the signature of the service operator for every value.</param>
    /// <param name="BinaryLadder">The versions of the label that the proof looks up.</param>
    /// <param name="Proof">The proof.</param>
    internal sealed record UpdateResponse(
        FullTreeHead Head, ulong Position, uint SkippedVersions, byte[][] Values, (byte[] Opening, byte[] Signature)[] Info, BinaryLadderStep[] BinaryLadder, CombinedTreeProof Proof)
    {
        public static UpdateResponse Read(WireReader reader, TransparencyConfiguration configuration)
        {
            return new UpdateResponse(
                FullTreeHead.Read(reader, configuration),
                reader.UInt64(),
                configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement ? reader.UInt32() : 0,
                reader.Vector(1, sizeof(uint), item => item.Opaque(4)),
                reader.Vector(1, SuiteAlgorithms.OpeningSize, item => (item.Raw(SuiteAlgorithms.OpeningSize), LabelValue.ReadSuffix(item, configuration))),
                BinaryLadderStep.ReadAll(reader, 1, configuration),
                CombinedTreeProof.Read(reader));
        }

        public void Write(WireWriter writer, TransparencyConfiguration configuration)
        {
            Head.Write(writer);
            writer.UInt64(Position);
            if (configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                writer.UInt32(SkippedVersions);
            }

            writer.Vector(Values, 1, (item, value) => item.Opaque(value, 4))
                .Vector(Info, 1, (item, info) => LabelValue.WriteSuffix(item.Raw(info.Opening), configuration, info.Signature));
            BinaryLadderStep.WriteAll(writer, 1, BinaryLadder);
            Proof.Write(writer);
        }
    }
}
