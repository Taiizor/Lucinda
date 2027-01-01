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

        /// <summary>The number of removed devices that a list names. When there are more, the account starts again, see <see cref="Start"/>.</summary>
        internal const int MaxRemoved = 256;

        /// <summary>The number of removed devices that the first list of a new start still names, if the account has removed too many.</summary>
        internal const int MaxKeptRemoved = MaxRemoved / 2;
        internal const int IdSize = 16;

        private const byte DeviceListType = 6;
        private const string SignaturePurpose = "device-list";
        private const int MaxKeySize = 8192;
        private readonly byte[] _signature;
        private byte[]? _id;
        private bool _isVerified;

        private DeviceList(CipherSuite suite, byte[] accountKey, long version, long start, IReadOnlyList<DeviceEntry> entries, IReadOnlyList<byte[]> removed, byte[] signature)
        {
            Suite = suite;
            AccountKey = accountKey;
            Version = version;
            Start = start;
            Entries = entries;
            Removed = removed;
            _signature = signature;
        }

        /// <summary>Gets the cipher suite of the account.</summary>
        public CipherSuite Suite { get; }

        /// <summary>Gets the version, which grows with every change. It is the time of the change in milliseconds, or higher.</summary>
        public long Version { get; }

        /// <summary>Gets the numbers of the devices. A number comes from the keys of the device, so no other device ever gets it.</summary>
        public IReadOnlyList<uint> Devices => [.. Entries.Select(entry => entry.DeviceId)];

        internal byte[] AccountKey { get; }

        /// <summary>
        /// Gets the version at which the account has started, or started again from a backup. Lists with a lower start cannot add devices any more, although nobody has removed them one by one.
        /// </summary>
        internal long Start { get; }

        internal IReadOnlyList<DeviceEntry> Entries { get; }

        /// <summary>Gets what <see cref="DeviceEntry.GetRemovedId"/> returns for the devices that were removed. They never come back.</summary>
        internal IReadOnlyList<byte[]> Removed { get; }

        /// <summary>Gets a hash of the content. Devices tell each other with it which list they have.</summary>
        internal byte[] Id => _id ??= Kdf.Hash(SignedPart())[..IdSize];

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

        /// <summary>
        /// Tells which one of two lists counts more. A server should only replace the list of an account with a newer one. When it refuses an older one, the device has to get the newer one, and
        /// pass it to <see cref="AccountMessaging.SetDevices(string?, DeviceList)"/>.
        /// </summary>
        /// <param name="other">The other list, or <c>null</c> when there is none yet.</param>
        /// <returns>
        /// <c>true</c> when the account has started again with this list or one before it, for example from a backup, or when this list has a higher version. When both are the same, everybody gets
        /// the same answer, but it has no meaning.
        /// </returns>
        public bool IsNewerThan(DeviceList? other)
        {
            if (other == null || (Start, Version) != (other.Start, other.Version))
            {
                return other == null || IsNewerThan(other.Start, other.Version);
            }

            return Id.AsSpan().SequenceCompareTo(other.Id) > 0;
        }

        internal bool IsNewerThan(long start, long version)
        {
            return Start > start || (Start == start && Version > version);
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
            long start = reader.Int64();
            DeviceEntry[] entries = new DeviceEntry[ReadCount(reader, MaxDevices)];
            for (int i = 0; i < entries.Length; i++)
            {
                entries[i] = new DeviceEntry(reader.Raw(PublicIdentity.DigestSize));
            }

            byte[][] removed = new byte[ReadCount(reader, MaxRemoved)][];
            for (int i = 0; i < removed.Length; i++)
            {
                removed[i] = reader.Raw(DeviceEntry.RemovedIdSize);
            }

            DeviceList list = new(suite, accountKey, version, start, entries, removed, reader.Vector(MaxKeySize));
            reader.End();
            RequireConsistency(entries, removed);
            return list;
        }

        /// <summary>Creates the first list of an account.</summary>
        internal static DeviceList Create(SuiteContext suite, AsymmetricKeyPair accountKey, PublicIdentity device, long now)
        {
            return Sign(suite, accountKey, now, now, [new DeviceEntry(device.Digest)], []);
        }

        /// <summary>Signs a list.</summary>
        internal static DeviceList Sign(SuiteContext suite, AsymmetricKeyPair accountKey, long version, long start, IEnumerable<DeviceEntry> entries, IEnumerable<byte[]> removed)
        {
            DeviceEntry[] devices = [.. entries];
            byte[][] gone = [.. removed];
            if (devices.Length > MaxDevices)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"An account can have at most {MaxDevices} devices.");
            }

            RequireConsistency(devices, gone);
            DeviceList unsigned = new(suite.Id, accountKey.PublicKey, version, start, devices, gone, []);
            byte[] signature = suite.Signer.Sign(accountKey.PrivateKey, SignaturePurpose, unsigned.SignedPart());
            return new DeviceList(suite.Id, accountKey.PublicKey, version, start, devices, gone, signature);
        }

        /// <summary>Fails when the list was not signed with the key of the account.</summary>
        internal DeviceList Verify(SuiteContext suite)
        {
            _isVerified = _isVerified || (Suite == suite.Id && suite.Signer.Verify(AccountKey, SignaturePurpose, SignedPart(), _signature));
            return _isVerified ? this : throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The signature of the device list is invalid.");
        }

        /// <summary>Returns the value that identifies the account. Safety numbers are computed from it.</summary>
        internal byte[] GetAccountDigest(SuiteContext suite)
        {
            return suite.Id == Suite ? GetAccountFingerprint() : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The account uses another cipher suite.");
        }

        private static int ReadCount(WireReader reader, int maximum)
        {
            int count = reader.UInt16();
            return count <= maximum ? count : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The list has too many devices.");
        }

        private static void RequireConsistency(DeviceEntry[] entries, byte[][] removed)
        {
            if (entries.Select(entry => entry.DeviceId).Distinct().Count() < entries.Length || entries.Any(entry => removed.Any(id => entry.IdentityDigest.AsSpan(0, DeviceEntry.RemovedIdSize).SequenceEqual(id))))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The list contains a device twice, or one that was removed.");
            }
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
                .Int64(Start)
                .UInt16((ushort)Entries.Count);
            foreach (DeviceEntry entry in Entries)
            {
                writer.Raw(entry.IdentityDigest);
            }

            writer.UInt16((ushort)Removed.Count);
            foreach (byte[] removed in Removed)
            {
                writer.Raw(removed);
            }

            return writer.ToArray();
        }
    }

    /// <summary>A device of an account.</summary>
    /// <param name="IdentityDigest">The digest of the identity of the device.</param>
    internal sealed record DeviceEntry(byte[] IdentityDigest)
    {
        public const int RemovedIdSize = 32;

        /// <summary>
        /// Gets the number of the device. Two devices that manage the account can add others without knowing of each other, so a number that is counted up would be used twice.
        /// </summary>
        public uint DeviceId => GetDeviceId(IdentityDigest);

        /// <summary>Returns the number for an identity. It is never zero, which stands for a device without an account.</summary>
        public static uint GetDeviceId(byte[] identityDigest)
        {
            return Math.Max(1, System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(identityDigest));
        }

        /// <summary>Returns what stays in a list when the device is removed.</summary>
        public static byte[] GetRemovedId(byte[] identityDigest)
        {
            return identityDigest[..RemovedIdSize];
        }

        public bool Equals(DeviceEntry? other)
        {
            return other != null && IdentityDigest.AsSpan().SequenceEqual(other.IdentityDigest);
        }

        public override int GetHashCode()
        {
            return (int)DeviceId;
        }
    }
}
#endif
