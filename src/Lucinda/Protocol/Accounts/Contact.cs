// <copyright file="Contact.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;

namespace Lucinda.Protocol.Accounts
{
    /// <summary>What is known about an account. Immutable.</summary>
    /// <param name="Name">What the local user calls the account.</param>
    /// <param name="AccountDigest">The digest of the account.</param>
    /// <param name="Devices">The latest known device list, or <c>null</c> when only another own device has seen it.</param>
    /// <param name="IsVerified">Whether the user has compared the safety number.</param>
    /// <param name="Pending">The device list of a different account that used the name, if any.</param>
    /// <param name="Acknowledged">For each device, the version of the own device list that it has.</param>
    internal sealed record Contact(
        string Name,
        byte[] AccountDigest,
        DeviceList? Devices,
        bool IsVerified,
        DeviceList? Pending,
        IReadOnlyDictionary<uint, long> Acknowledged)
    {
        public static Contact Create(SuiteContext suite, string name, DeviceList devices)
        {
            return new Contact(name, devices.GetAccountDigest(suite), devices, false, null, new Dictionary<uint, long>());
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
            return devices == null || (Devices != null && devices.Version <= Devices.Version)
                ? this
                : this with
                {
                    Devices = devices,
                    Acknowledged = new Dictionary<uint, long>(Acknowledged.Where(pair => devices.FindIdentity(pair.Key) != null)),
                };
        }

        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            writer
                .Text(Name)
                .Raw(AccountDigest)
                .Optional(Devices?.ToBytes())
                .Bool(IsVerified)
                .Optional(Pending?.ToBytes())
                .UInt32((uint)Acknowledged.Count);
            foreach (KeyValuePair<uint, long> pair in Acknowledged)
            {
                writer.UInt32(pair.Key).Int64(pair.Value);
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
            byte[]? pending = reader.Optional();
            Dictionary<uint, long> acknowledged = [];
            for (int i = reader.Count(12); i > 0; i--)
            {
                if (!acknowledged.TryAdd(reader.UInt32(), reader.Int64()))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The contact contains a device twice.");
                }
            }

            reader.End();
            return new Contact(
                name,
                digest,
                devices == null ? null : DeviceList.Read(devices),
                isVerified,
                pending == null ? null : DeviceList.Read(pending),
                acknowledged);
        }
    }
}
#endif
