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
    /// <param name="List">
    /// The latest known device list, or <c>null</c> when only another own device has seen it. It is kept as it was signed, so it can contain devices from
    /// <see cref="Removed"/>. Use <see cref="Devices"/> to find out which devices count.
    /// </param>
    internal sealed record Contact(string Name, byte[] AccountDigest, DeviceList? List)
    {
        /// <summary>A limit for the memory that the list of a contact can use up. An account has far fewer devices.</summary>
        private const int MaxRemoved = 256;

        /// <summary>Gets a value indicating whether the user has compared the safety number.</summary>
        public bool IsVerified { get; init; }

        /// <summary>Gets the identity of the other own device that has reported the comparison, or <c>null</c> when it happened on this one.</summary>
        public byte[]? VerifiedBy { get; init; }

        /// <summary>Gets the device list of a different account that used the name, if any.</summary>
        public DeviceList? Pending { get; init; }

        /// <summary>Gets a value indicating whether the devices have changed, and the application may not know it yet.</summary>
        public bool HasNewDevices { get; init; }

        /// <summary>Gets for each device the version of the own device list that it has.</summary>
        public IReadOnlyDictionary<uint, long> Acknowledged { get; init; } = new Dictionary<uint, long>();

        /// <summary>
        /// Gets the identities of devices that were in an earlier list, and then missing. They never come back: somebody who signs a new list on the basis of an old
        /// one would otherwise bring back a stolen device. A device that is added again gets a new identity.
        /// </summary>
        public IReadOnlyList<byte[]> Removed { get; init; } = [];

        /// <summary>Gets the devices of the account.</summary>
        public IEnumerable<DeviceEntry> Devices => List?.Entries.Where(entry => !WasRemoved(entry.IdentityDigest)) ?? [];

        public static Contact Create(SuiteContext suite, string name, DeviceList devices)
        {
            return new Contact(name, devices.GetAccountDigest(suite), devices);
        }

        public uint? FindDevice(byte[] identityDigest)
        {
            return Devices.FirstOrDefault(entry => CryptoHelpers.ConstantTimeEquals(entry.IdentityDigest, identityDigest))?.DeviceId;
        }

        public byte[]? FindIdentity(uint deviceId)
        {
            return Devices.FirstOrDefault(entry => entry.DeviceId == deviceId)?.IdentityDigest;
        }

        public bool WasRemoved(byte[] identityDigest)
        {
            return Removed.Any(removed => CryptoHelpers.ConstantTimeEquals(removed, identityDigest));
        }

        /// <summary>
        /// Remembers which device list a device has. A late message can bring back an earlier version. Then the list is only sent once more.
        /// </summary>
        public Contact WithAcknowledged(uint deviceId, long version)
        {
            return Acknowledged.GetValueOrDefault(deviceId) == version
                ? this
                : this with { Acknowledged = new Dictionary<uint, long>(Acknowledged) { [deviceId] = version } };
        }

        /// <summary>Takes over a device list of the same account when it is newer.</summary>
        public Contact WithDevices(DeviceList? devices)
        {
            if (devices == null || (List != null && devices.Version <= List.Version))
            {
                return this;
            }

            byte[][] gone = [.. Devices.Select(entry => entry.IdentityDigest).Where(identity => devices.FindDevice(identity) == null)];
            Contact next = this with { List = devices, HasNewDevices = true, Removed = [.. Removed.Concat(gone).TakeLast(MaxRemoved)] };

            // The identity counts, because two devices that manage the account at the same time can give the same number to different devices.
            return next with
            {
                Acknowledged = new Dictionary<uint, long>(Acknowledged.Where(pair =>
                    FindIdentity(pair.Key) is { } identity && CryptoHelpers.ConstantTimeEquals(next.FindIdentity(pair.Key), identity))),
            };
        }

        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            writer
                .Text(Name)
                .Raw(AccountDigest)
                .Optional(List?.ToBytes())
                .Bool(IsVerified)
                .Optional(VerifiedBy)
                .Optional(Pending?.ToBytes())
                .Bool(HasNewDevices)
                .UInt32((uint)Acknowledged.Count);
            foreach (KeyValuePair<uint, long> pair in Acknowledged)
            {
                writer.UInt32(pair.Key).Int64(pair.Value);
            }

            writer.UInt32((uint)Removed.Count);
            foreach (byte[] identity in Removed)
            {
                writer.Raw(identity);
            }

            return writer.ToArray();
        }

        public static Contact Deserialize(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            suite.ReadHeader(reader);
            string name = reader.Text(int.MaxValue);
            byte[] digest = reader.Raw(PublicIdentity.DigestSize);
            byte[]? devices = reader.Optional();
            bool isVerified = reader.Bool();
            byte[]? verifiedBy = reader.Optional();
            byte[]? pending = reader.Optional();
            bool hasNewDevices = reader.Bool();
            Dictionary<uint, long> acknowledged = [];
            for (int i = reader.Count(12); i > 0; i--)
            {
                if (!acknowledged.TryAdd(reader.UInt32(), reader.Int64()))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The contact contains a device twice.");
                }
            }

            byte[][] removed = new byte[reader.Count(PublicIdentity.DigestSize)][];
            for (int i = 0; i < removed.Length; i++)
            {
                removed[i] = reader.Raw(PublicIdentity.DigestSize);
            }

            reader.End();
            return new Contact(name, digest, devices == null ? null : DeviceList.Read(devices))
            {
                IsVerified = isVerified,
                VerifiedBy = verifiedBy,
                Pending = pending == null ? null : DeviceList.Read(pending),
                HasNewDevices = hasNewDevices,
                Acknowledged = acknowledged,
                Removed = removed,
            };
        }
    }
}
#endif
