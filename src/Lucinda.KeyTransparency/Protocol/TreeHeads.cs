// <copyright file="TreeHeads.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>The signature of the log for its state, section 11.2.</summary>
    internal sealed class TreeHead(ulong size, byte[] signature)
    {
        public ulong Size { get; } = size;

        public byte[] Signature { get; } = signature;

        public static TreeHead Read(WireReader reader)
        {
            return new TreeHead(reader.UInt64(), reader.Opaque(2));
        }

        /// <summary>Returns the data that the log signs.</summary>
        public static byte[] GetSignedData(TransparencyConfiguration configuration, ulong size, byte[] root)
        {
            return new WireWriter().Raw(configuration.Encoded).UInt64(size).Raw(root).ToArray();
        }

        public void Write(WireWriter writer)
        {
            writer.UInt64(Size).Opaque(Signature, 2);
        }
    }

    /// <summary>The signature of a third-party auditor for the last state that it has audited, section 11.3.</summary>
    internal sealed class AuditorTreeHead(ulong timestamp, ulong size, byte[] signature)
    {
        public ulong Timestamp { get; } = timestamp;

        public ulong Size { get; } = size;

        public byte[] Signature { get; } = signature;

        public static AuditorTreeHead Read(WireReader reader)
        {
            return new AuditorTreeHead(reader.UInt64(), reader.UInt64(), reader.Opaque(2));
        }

        /// <summary>Returns the data that the auditor signs.</summary>
        public static byte[] GetSignedData(TransparencyConfiguration configuration, ulong timestamp, ulong size, byte[] root)
        {
            return new WireWriter().Raw(configuration.Encoded).UInt64(timestamp).UInt64(size).Raw(root).ToArray();
        }

        public void Write(WireWriter writer)
        {
            writer.UInt64(Timestamp).UInt64(Size).Opaque(Signature, 2);
        }
    }

    /// <summary>The state of the log that an answer refers to, section 11.4.</summary>
    /// <param name="head">The signature of the log, or <c>null</c> when the log has not changed since the last request.</param>
    /// <param name="auditorHead">The signature of the auditor, if the log has one.</param>
    internal sealed class FullTreeHead(TreeHead? head, AuditorTreeHead? auditorHead)
    {
        private const byte Same = 1;
        private const byte Updated = 2;

        public TreeHead? Head { get; } = head;

        public AuditorTreeHead? AuditorHead { get; } = auditorHead;

        public static FullTreeHead Read(WireReader reader, TransparencyConfiguration configuration)
        {
            switch (reader.Byte())
            {
                case Same:
                    return new FullTreeHead(null, null);
                case Updated:
                    TreeHead head = TreeHead.Read(reader);
                    return new FullTreeHead(head, configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing ? AuditorTreeHead.Read(reader) : null);
                default:
                    throw TransparencyException.Malformed("The type of a tree head is unknown.");
            }
        }

        public void Write(WireWriter writer)
        {
            writer.Byte(Head == null ? Same : Updated);
            Head?.Write(writer);
            AuditorHead?.Write(writer);
        }
    }
}
