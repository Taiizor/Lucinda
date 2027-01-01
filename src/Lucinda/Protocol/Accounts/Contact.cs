// <copyright file="Contact.cs" company="Lucinda">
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
    /// <summary>What is known about an account. Immutable.</summary>
    /// <param name="Name">What the local user calls the account.</param>
    /// <param name="AccountDigest">The digest of the account.</param>
    /// <param name="Account">The devices, or <c>null</c> when only another own device has seen them.</param>
    internal sealed record Contact(string Name, byte[] AccountDigest, AccountDevices? Account)
    {
        /// <summary>Gets a value indicating whether the user has compared the safety number.</summary>
        public bool IsVerified { get; init; }

        /// <summary>Gets the identity of the other own device that has reported the comparison, or <c>null</c> when it happened on this one.</summary>
        public byte[]? VerifiedBy { get; init; }

        /// <summary>
        /// Gets the identity of the other own device that has reported which account the name belongs to, or <c>null</c> when this device knows it from the server or from the user.
        /// </summary>
        public byte[]? ReportedBy { get; init; }

        /// <summary>Gets the device list of a different account that used the name, if any.</summary>
        public DeviceList? Pending { get; init; }

        /// <summary>Gets a value indicating whether the devices have changed, and the application may not know it yet.</summary>
        public bool HasNewDevices { get; init; }

        /// <summary>Gets what the devices of the account know.</summary>
        public IReadOnlyDictionary<uint, DeviceKnowledge> Knowledge { get; init; } = new Dictionary<uint, DeviceKnowledge>();

        /// <summary>Gets the devices of the account.</summary>
        public IReadOnlyList<DeviceEntry> Devices => Account?.Entries ?? [];

        public static Contact Create(SuiteContext suite, string name, IReadOnlyList<DeviceList> lists)
        {
            return new Contact(name, lists[0].GetAccountDigest(suite), AccountDevices.Create(lists));
        }

        public uint? FindDevice(byte[] identityDigest)
        {
            return Account?.FindDevice(identityDigest);
        }

        public byte[]? FindIdentity(uint deviceId)
        {
            return Account?.FindIdentity(deviceId);
        }

        /// <summary>Changes what is known about a device.</summary>
        public Contact WithKnowledge(uint deviceId, DeviceKnowledge next)
        {
            return next == Knowledge.GetValueOrDefault(deviceId) ? this : this with { Knowledge = new Dictionary<uint, DeviceKnowledge>(Knowledge) { [deviceId] = next } };
        }

        /// <summary>Takes over what device lists of the same account say.</summary>
        public Contact WithDevices(IReadOnlyList<DeviceList> lists)
        {
            return lists.Count == 0 ? this : WithDevices(Account?.Add(lists) ?? AccountDevices.Create(lists));
        }

        public Contact WithDevices(AccountDevices next)
        {
            return ReferenceEquals(next, Account) ? this : this with
            {
                Account = next,
                HasNewDevices = HasNewDevices || !next.HasSameDevicesAs(Account),
                Knowledge = new Dictionary<uint, DeviceKnowledge>(Knowledge.Where(pair => next.FindIdentity(pair.Key) != null)),
            };
        }

        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            writer.Text(Name).Raw(AccountDigest);
            AccountDevices.WriteLists(writer, Account?.Lists ?? []);
            writer
                .Bool(IsVerified)
                .Optional(VerifiedBy)
                .Optional(ReportedBy)
                .Optional(Pending?.ToBytes())
                .Bool(HasNewDevices)
                .UInt32((uint)Knowledge.Count);
            foreach (KeyValuePair<uint, DeviceKnowledge> pair in Knowledge)
            {
                writer.UInt32(pair.Key).Raw(pair.Value.KnownState).Bool(pair.Value.NeedsLists);
            }

            return writer.ToArray();
        }

        public static Contact Deserialize(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            suite.ReadHeader(reader);
            string name = reader.Text(int.MaxValue);
            byte[] digest = reader.Raw(PublicIdentity.DigestSize);
            DeviceList[] lists = AccountDevices.ReadLists(reader);
            bool isVerified = reader.Bool();
            byte[]? verifiedBy = reader.Optional();
            byte[]? reportedBy = reader.Optional();
            byte[]? pending = reader.Optional();
            bool hasNewDevices = reader.Bool();
            Dictionary<uint, DeviceKnowledge> knowledge = [];
            for (int i = reader.Count(5 + DeviceList.IdSize); i > 0; i--)
            {
                if (!knowledge.TryAdd(reader.UInt32(), new DeviceKnowledge(reader.Raw(DeviceList.IdSize), reader.Bool())))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The contact contains a device twice.");
                }
            }

            reader.End();
            return new Contact(name, digest, lists.Length == 0 ? null : AccountDevices.Create(lists))
            {
                IsVerified = isVerified,
                VerifiedBy = verifiedBy,
                ReportedBy = reportedBy,
                Pending = pending == null ? null : DeviceList.Read(pending),
                HasNewDevices = hasNewDevices,
                Knowledge = knowledge,
            };
        }
    }

    /// <summary>What a device of an account knows about the devices of both accounts, as its last message has shown.</summary>
    /// <param name="KnownState">The <see cref="AccountDevices.Id"/> of what it knows about the local account.</param>
    /// <param name="NeedsLists">Whether it knows less or something else about its own account, and the next message should contain the lists of it.</param>
    internal sealed record DeviceKnowledge(byte[] KnownState, bool NeedsLists)
    {
        public bool Equals(DeviceKnowledge? other)
        {
            return other != null && NeedsLists == other.NeedsLists && CryptoHelpers.ConstantTimeEquals(KnownState, other.KnownState);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(KnownState[0], NeedsLists);
        }
    }
}
#endif
