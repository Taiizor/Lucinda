// <copyright file="ManagerUpdateRequest.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>A request of the owner of a label with the signatures of the service operator, section 15.1.</summary>
    /// <param name="Last">The number of entries that the user has seen.</param>
    /// <param name="Label">The label.</param>
    /// <param name="GreatestVersion">The newest version that the user knows.</param>
    /// <param name="Values">The new values with their signatures.</param>
    /// <param name="SignedVersion">The version that the first signature is for.</param>
    internal sealed record ManagerUpdateRequest(ulong? Last, string Label, uint? GreatestVersion, LabelValue[] Values, uint SignedVersion)
    {
        public static ManagerUpdateRequest Read(WireReader reader, TransparencyConfiguration configuration)
        {
            return new ManagerUpdateRequest(
                reader.Optional(item => item.UInt64()),
                TransparencyRequest.ReadLabel(reader),
                reader.Optional(item => item.UInt32()),
                reader.Vector(1, 6, item => LabelValue.Read(item, configuration)),
                reader.UInt32());
        }

        public void Write(WireWriter writer, TransparencyConfiguration configuration)
        {
            writer.Optional(Last, (item, last) => item.UInt64(last))
                .Opaque(LabelValue.Encode(Label), 1)
                .Optional(GreatestVersion, (item, version) => item.UInt32(version))
                .Vector(Values, 1, (item, value) => value.Write(item, configuration))
                .UInt32(SignedVersion);
        }
    }
}
