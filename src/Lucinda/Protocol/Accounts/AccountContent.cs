// <copyright file="AccountContent.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;
using Lucinda.Utilities;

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
    /// <param name="Binding">
    /// Which account sends the message to which one, see <see cref="Bind"/>. Identities alone do not tell that: everybody can write the identity of somebody else into the
    /// own device list. Without this value Mallory could forward a message that Alice has sent to her to Bob, or Alice could take a message of Bob for one of Mallory.
    /// </param>
    /// <param name="KnownState">The <see cref="AccountDevices.Id"/> of what the sender knows about the devices of the recipient.</param>
    /// <param name="SenderLists">The device lists of the sender. They are part of every message until the recipient has shown with its <paramref name="KnownState"/> that it knows the same.</param>
    /// <param name="RecipientLists">
    /// The device lists of the recipient, when its last message has shown that it knows something else. So a server cannot hide from a device what its own account has changed.
    /// </param>
    /// <param name="Kind">The kind of the data.</param>
    /// <param name="Recipient">To whom a copied message was sent, or <c>null</c> when it was only meant for the own devices.</param>
    /// <param name="Data">The data.</param>
    internal sealed record AccountContent(
        byte[] Binding,
        byte[] KnownState,
        IReadOnlyList<DeviceList> SenderLists,
        IReadOnlyList<DeviceList> RecipientLists,
        AccountContentKind Kind,
        CopiedRecipient? Recipient,
        byte[] Data)
    {
        /// <summary>Nobody can find another pair of accounts for 32 bytes of the hash.</summary>
        public const int BindingSize = 32;

        /// <summary>Computes the value that ties a message to both accounts.</summary>
        public static byte[] Bind(SuiteContext suite, byte[] senderAccount, byte[] recipientAccount)
        {
            using WireWriter writer = new();
            return Kdf.Hash(writer.Text(suite.Label("account-binding")).Raw(senderAccount).Raw(recipientAccount).ToArray())[..BindingSize];
        }

        /// <summary>Tells whether a device of one account has written the message to the other account.</summary>
        public bool IsFor(SuiteContext suite, byte[] senderAccount, byte[] recipientAccount)
        {
            return CryptoHelpers.ConstantTimeEquals(Binding, Bind(suite, senderAccount, recipientAccount));
        }

        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            writer.Raw(Binding).Raw(KnownState);
            AccountDevices.WriteLists(writer, SenderLists);
            AccountDevices.WriteLists(writer, RecipientLists);
            writer.Byte((byte)Kind);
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
            byte[] binding = reader.Raw(BindingSize);
            byte[] knownState = reader.Raw(DeviceList.IdSize);
            DeviceList[] senderLists = AccountDevices.ReadLists(reader);
            DeviceList[] recipientLists = AccountDevices.ReadLists(reader);
            AccountContentKind kind = (AccountContentKind)reader.Byte();
            if (kind is not (AccountContentKind.Data or AccountContentKind.Copy or AccountContentKind.GroupKey))
            {
                throw new ProtocolException(CryptoErrorCode.UnexpectedContent, "The message contains data of an unknown kind. A newer version may be able to read it.");
            }

            CopiedRecipient? recipient = kind == AccountContentKind.Copy && reader.Bool()
                ? new CopiedRecipient(Guarded.RequireName(reader.Text(), "name"), reader.Raw(PublicIdentity.DigestSize), reader.Bool())
                : null;
            AccountContent content = new(
                binding,
                knownState,
                senderLists,
                recipientLists,
                kind,
                recipient,
                reader.Vector());
            reader.End();
            return content;
        }
    }
}
#endif
