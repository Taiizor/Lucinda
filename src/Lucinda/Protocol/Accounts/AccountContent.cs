// <copyright file="AccountContent.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;

namespace Lucinda.Protocol.Accounts
{
    internal enum AccountContentKind : byte
    {
        /// <summary>Data for the recipient.</summary>
        Data = 1,

        /// <summary>A copy of a sent message for another device of the same account.</summary>
        Copy = 2,

        /// <summary>A sender key.</summary>
        GroupKey = 3,
    }

    /// <summary>To whom a copied message was sent.</summary>
    /// <param name="Name">What the user calls the contact.</param>
    /// <param name="AccountDigest">The account of the contact.</param>
    /// <param name="IsVerified">Whether the user has compared the safety number.</param>
    internal sealed record CopiedRecipient(string Name, byte[] AccountDigest, bool IsVerified);

    /// <summary>What one device of an account sends to another device.</summary>
    /// <param name="KnownVersion">The version of the device list of the recipient that the sender knows, or zero.</param>
    /// <param name="DeviceList">
    /// The device list of the sender. It is part of every message until the recipient has shown with its <paramref name="KnownVersion"/> that it has it.
    /// </param>
    /// <param name="Kind">The kind of the data.</param>
    /// <param name="Recipient">To whom a copied message was sent, or <c>null</c> when it was only meant for the own devices.</param>
    /// <param name="Data">The data.</param>
    internal sealed record AccountContent(
        long KnownVersion,
        DeviceList? DeviceList,
        AccountContentKind Kind,
        CopiedRecipient? Recipient,
        byte[] Data)
    {
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            writer.Int64(KnownVersion).Optional(DeviceList?.ToBytes()).Byte((byte)Kind);
            if (Kind == AccountContentKind.Copy)
            {
                writer.Bool(Recipient != null);
                if (Recipient != null)
                {
                    writer.Text(Recipient.Name).Raw(Recipient.AccountDigest).Bool(Recipient.IsVerified);
                }
            }

            return writer.Vector(Data).ToArray();
        }

        public static AccountContent Read(byte[] data)
        {
            WireReader reader = new(data);
            long knownVersion = reader.Int64();
            byte[]? list = reader.Optional();
            AccountContentKind kind = (AccountContentKind)reader.Byte();
            if (kind is not (AccountContentKind.Data or AccountContentKind.Copy or AccountContentKind.GroupKey))
            {
                throw new ProtocolException(CryptoErrorCode.UnexpectedContent, "The message contains data of an unknown kind. A newer version may be able to read it.");
            }

            CopiedRecipient? recipient = kind == AccountContentKind.Copy && reader.Bool()
                ? new CopiedRecipient(Guarded.RequireName(reader.Text(), "name"), reader.Raw(PublicIdentity.DigestSize), reader.Bool())
                : null;
            AccountContent content = new(knownVersion, list == null ? null : DeviceList.Read(list), kind, recipient, reader.Vector());
            reader.End();
            return content;
        }
    }
}
#endif
