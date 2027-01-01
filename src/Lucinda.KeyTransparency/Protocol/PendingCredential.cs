// <copyright file="PendingCredential.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Trees;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>What a user keeps of a provisional credential until it is confirmed, section 14.2.</summary>
    /// <param name="Data">The credential.</param>
    /// <param name="Label">The label.</param>
    /// <param name="Version">The version.</param>
    /// <param name="Terminal">The first entry with the version that the search has inspected.</param>
    /// <param name="PrefixRoot">The root of the prefix tree of this entry.</param>
    /// <param name="Tree">The state of the log in the credential. It may be another one than the user sees.</param>
    /// <param name="State">The versions that the proof of the confirmation looks up.</param>
    internal sealed record PendingCredential(byte[] Data, string Label, uint Version, ulong Terminal, byte[] PrefixRoot, RetainedTree Tree, LabelState State)
    {
        public static PendingCredential Read(WireReader reader)
        {
            return new PendingCredential(
                reader.Opaque(4), TransparencyRequest.ReadLabel(reader), reader.UInt32(), reader.UInt64(), reader.Raw(32), RetainedTree.Read(reader), LabelState.Read(reader));
        }

        public void Write(WireWriter writer)
        {
            writer.Opaque(Data, 4).Opaque(LabelValue.Encode(Label), 1).UInt32(Version).UInt64(Terminal).Raw(PrefixRoot);
            Tree.Write(writer);
            State.Write(writer);
        }
    }
}
