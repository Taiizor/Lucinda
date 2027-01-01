// <copyright file="AuditorUpdate.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>What the log tells an auditor about a new entry, section 15.2.</summary>
    /// <param name="Timestamp">The timestamp of the entry.</param>
    /// <param name="Added">The new leaves of the prefix tree.</param>
    /// <param name="Removed">The leaves that do not exist anymore.</param>
    /// <param name="Moved">The leaves that have moved up, because they have lost their sibling. The draft calls them <c>leaves</c>.</param>
    /// <param name="Proof">The searches for all of them in the prefix tree of the previous entry.</param>
    internal sealed record AuditorUpdate(ulong Timestamp, PrefixLeaf[] Added, PrefixLeaf[] Removed, PrefixLeaf[] Moved, PrefixProof Proof)
    {
        public static AuditorUpdate Read(WireReader reader)
        {
            return new AuditorUpdate(
                reader.UInt64(),
                reader.Vector(4, PrefixLeaf.Size, PrefixLeaf.Read),
                reader.Vector(4, PrefixLeaf.Size, PrefixLeaf.Read),
                reader.Vector(4, PrefixLeaf.Size, PrefixLeaf.Read),
                PrefixProof.Read(reader));
        }

        public void Write(WireWriter writer)
        {
            writer.UInt64(Timestamp).Vector(Added, 4, WriteLeaf).Vector(Removed, 4, WriteLeaf).Vector(Moved, 4, WriteLeaf);
            Proof.Write(writer);

            static void WriteLeaf(WireWriter item, PrefixLeaf leaf)
            {
                leaf.Write(item);
            }
        }
    }
}
