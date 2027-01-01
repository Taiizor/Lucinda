// <copyright file="DeviceList.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Accounts
{
    /// <summary>
    /// The devices of an account, signed with the key of the account. The user uploads it to a server, and contacts get it from there or inside of
    /// messages. A server can neither add a device nor hide for long that one was removed.
    /// </summary>
    public sealed class DeviceList
    {
        /// <summary>The largest number of devices of one account.</summary>
        public const int MaxDevices = 100;

        private const byte DeviceListType = 6;
        private const string SignaturePurpose = "device-list";
        private const int MaxKeySize = 8192;
        private readonly byte[] _signature;

        private DeviceList(CipherSuite suite, byte[] accountKey, long version, uint nextDeviceId, IReadOnlyList<DeviceEntry> entries, byte[] signature)
        {
            Suite = suite;
            AccountKey = accountKey;
            Version = version;
            NextDeviceId = nextDeviceId;
            Entries = entries;
            _signature = signature;
        }

        /// <summary>Gets the cipher suite of the account.</summary>
        public CipherSuite Suite { get; }

        /// <summary>Gets the version, which grows with every change. It is the time of the change in milliseconds, or higher.</summary>
        public long Version { get; }

        /// <summary>Gets the numbers of the devices. The number of a removed device is never used again.</summary>
        public IReadOnlyList<uint> Devices => [.. Entries.Select(entry => entry.DeviceId)];

        internal byte[] AccountKey { get; }

        internal uint NextDeviceId { get; }

        internal IReadOnlyList<DeviceEntry> Entries { get; }

        /// <summary>Serializes the list.</summary>
        /// <returns>The serialized list, which contains only public data.</returns>
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            return writer.Raw(SignedPart()).Vector(_signature).ToArray();
        }

        /// <summary>Reads a serialized list. The signature is verified later, when the list is used.</summary>
        /// <param name="data">The serialized list.</param>
        /// <returns>The list, or a failure when the data is malformed.</returns>
        public static CryptoResult<DeviceList> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<DeviceList>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the device list", () => Read(data));
        }

        /// <summary>
        /// Gets a hash that identifies the account. It stays the same when devices are added or removed, and two accounts never have the same. A public directory can contain it, so that
        /// users recognize the account without comparing safety numbers.
        /// </summary>
        /// <returns>64 bytes, which are not secret.</returns>
        public byte[] GetAccountFingerprint()
        {
            using WireWriter writer = new();
            return Kdf.Hash(writer.Text(SuiteContext.Label(Suite, "account")).Vector(AccountKey).ToArray());
        }

        internal static DeviceList Read(byte[] data)
        {
            WireReader reader = new(data);
            CipherSuite suite = SuiteContext.ReadSuite(reader);
            if (reader.Byte() != DeviceListType)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The data is not a device list.");
            }

            byte[] accountKey = reader.Vector(MaxKeySize);
            long version = reader.Int64();
            uint nextDeviceId = reader.UInt32();
            DeviceEntry[] entries = new DeviceEntry[reader.UInt16()];
            if (entries.Length > MaxDevices)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The list has too many devices.");
            }

            for (int i = 0; i < entries.Length; i++)
            {
                entries[i] = new DeviceEntry(reader.UInt32(), reader.Raw(PublicIdentity.DigestSize));
                if (entries[i].DeviceId >= nextDeviceId || (i > 0 && entries[i].DeviceId <= entries[i - 1].DeviceId))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The devices are not in order.");
                }
            }

            DeviceList list = new(suite, accountKey, version, nextDeviceId, entries, reader.Vector(MaxKeySize));
            reader.End();
            return list;
        }

        /// <summary>Creates the first list of an account.</summary>
        internal static DeviceList Create(SuiteContext suite, AsymmetricKeyPair accountKey, PublicIdentity device, long now)
        {
            return Sign(suite, accountKey, now, 2, [new DeviceEntry(1, device.Digest)]);
        }

        /// <summary>Creates the next version with one more device.</summary>
        internal DeviceList Add(SuiteContext suite, AsymmetricKeyPair accountKey, byte[] deviceDigest, long now)
        {
            if (Entries.Count >= MaxDevices)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"An account can have at most {MaxDevices} devices.");
            }

            return FindDevice(deviceDigest) == null
                ? Sign(suite, accountKey, Math.Max(now, Version + 1), checked(NextDeviceId + 1), [.. Entries, new DeviceEntry(NextDeviceId, deviceDigest)])
                : throw new ProtocolException(CryptoErrorCode.InvalidArgument, "The device belongs to the account already.");
        }

        /// <summary>Creates the next version without a device.</summary>
        internal DeviceList Remove(SuiteContext suite, AsymmetricKeyPair accountKey, uint deviceId, long now)
        {
            return Sign(suite, accountKey, Math.Max(now, Version + 1), NextDeviceId, [.. Entries.Where(entry => entry.DeviceId != deviceId)]);
        }

        /// <summary>Creates the next version with a new device and only some of the others.</summary>
        internal DeviceList Replace(SuiteContext suite, AsymmetricKeyPair accountKey, HashSet<uint> keptDevices, byte[] deviceDigest, long now)
        {
            if (!keptDevices.IsSubsetOf(Devices))
            {
                throw new ProtocolException(CryptoErrorCode.UnknownDevice, "A device that should be kept does not belong to the account.");
            }

            DeviceEntry[] kept = [.. Entries.Where(entry => keptDevices.Contains(entry.DeviceId) && !CryptoHelpers.ConstantTimeEquals(entry.IdentityDigest, deviceDigest))];
            return Sign(suite, accountKey, Math.Max(now, Version + 1), checked(NextDeviceId + 1), [.. kept, new DeviceEntry(NextDeviceId, deviceDigest)]).Verify(suite);
        }

        /// <summary>Fails when the list was not signed with the key of the account.</summary>
        internal DeviceList Verify(SuiteContext suite)
        {
            return Suite == suite.Id && suite.Signer.Verify(AccountKey, SignaturePurpose, SignedPart(), _signature)
                ? this
                : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The signature of the device list is invalid.");
        }

        /// <summary>Returns the value that identifies the account. Safety numbers are computed from it.</summary>
        internal byte[] GetAccountDigest(SuiteContext suite)
        {
            return suite.Id == Suite ? GetAccountFingerprint() : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The account uses another cipher suite.");
        }

        internal uint? FindDevice(byte[] deviceDigest)
        {
            return Entries.FirstOrDefault(entry => CryptoHelpers.ConstantTimeEquals(entry.IdentityDigest, deviceDigest))?.DeviceId;
        }

        internal byte[]? FindIdentity(uint deviceId)
        {
            return Entries.FirstOrDefault(entry => entry.DeviceId == deviceId)?.IdentityDigest;
        }

        private static DeviceList Sign(SuiteContext suite, AsymmetricKeyPair accountKey, long version, uint nextDeviceId, DeviceEntry[] entries)
        {
            DeviceList unsigned = new(suite.Id, accountKey.PublicKey, version, nextDeviceId, entries, []);
            byte[] signature = suite.Signer.Sign(accountKey.PrivateKey, SignaturePurpose, unsigned.SignedPart());
            return new DeviceList(suite.Id, accountKey.PublicKey, version, nextDeviceId, entries, signature);
        }

        private byte[] SignedPart()
        {
            using WireWriter writer = new();
            writer
                .Byte(SuiteContext.FormatVersion)
                .UInt16((ushort)Suite)
                .Byte(DeviceListType)
                .Vector(AccountKey)
                .Int64(Version)
                .UInt32(NextDeviceId)
                .UInt16((ushort)Entries.Count);
            foreach (DeviceEntry entry in Entries)
            {
                writer.UInt32(entry.DeviceId).Raw(entry.IdentityDigest);
            }

            return writer.ToArray();
        }
    }

    /// <summary>A device of an account.</summary>
    /// <param name="DeviceId">The number of the device.</param>
    /// <param name="IdentityDigest">The digest of the identity of the device.</param>
    internal sealed record DeviceEntry(uint DeviceId, byte[] IdentityDigest);
}
#endif
