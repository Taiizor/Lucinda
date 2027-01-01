// <copyright file="AccountDevices.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Accounts
{
    /// <summary>
    /// What the signed device lists of an account say together. Immutable. Two devices that manage an account can change the list without knowing of each other, and then there are several lists.
    /// Whoever knows the same lists gets the same result, in whatever order they arrive. Nothing counts that no list says, so that everybody can be convinced by passing on the lists.
    /// </summary>
    /// <remarks>
    /// The devices are the ones in all lists with the highest start, without those that any list names as removed. A list with a lower start is from before a backup was restored. It can only remove.
    /// When there are more than an account can have, only the first ones count, until one of them is removed.
    /// </remarks>
    internal sealed class AccountDevices
    {
        /// <summary>The number of lists that are kept. Only more managers that change the list at the same time could need more, or somebody who wants to fill the storage of contacts.</summary>
        public const int MaxLists = 8;

        private readonly byte[][] _removed;
        private readonly bool _hasTooMany;

        private AccountDevices(DeviceList[] lists, DeviceEntry[] entries, byte[][] removed)
        {
            Lists = lists;
            Entries = entries.Length > DeviceList.MaxDevices ? entries[..DeviceList.MaxDevices] : entries;
            _hasTooMany = entries.Length > DeviceList.MaxDevices;
            _removed = removed;
            Id = GetId(lists);
        }

        /// <summary>Gets the newest list, and then every other one that says something that the lists before it do not.</summary>
        public IReadOnlyList<DeviceList> Lists { get; }

        public DeviceList Newest => Lists[0];

        /// <summary>Gets the devices of the account.</summary>
        public IReadOnlyList<DeviceEntry> Entries { get; }

        /// <summary>Gets a hash of the lists. Devices tell each other with it what they know.</summary>
        public byte[] Id { get; }

        /// <summary>Gets a value indicating whether a device with the key of the account should combine the lists into a new one.</summary>
        public bool CanBeCombined => Lists.Count > 1 && !_hasTooMany;

        public static AccountDevices Create(IEnumerable<DeviceList> lists)
        {
            List<DeviceList> ordered = [];
            foreach (DeviceList list in lists)
            {
                int index = ordered.FindIndex(list.IsNewerThan);
                ordered.Insert(index < 0 ? ordered.Count : index, list);
            }

            long start = ordered[0].Start;
            HashSet<byte[]> allRemoved = new(ordered.SelectMany(list => list.Removed), RemovedIdComparer.Instance);
            HashSet<byte[]> current = new(
                ordered.Where(list => list.Start == start).SelectMany(list => list.Entries).Select(entry => DeviceEntry.GetRemovedId(entry.IdentityDigest)), RemovedIdComparer.Instance);
            HashSet<byte[]> knownRemoved = new(RemovedIdComparer.Instance);
            List<byte[]> removed = [];
            HashSet<uint> known = [];
            List<DeviceEntry> entries = [];
            List<DeviceList> kept = [];
            foreach (DeviceList list in ordered)
            {
                // The numbers are compared, because nobody could address two devices with the same one.
                bool isCurrent = list.Start == start;
                DeviceEntry[] newEntries = isCurrent ? [.. list.Entries.Where(entry => !allRemoved.Contains(DeviceEntry.GetRemovedId(entry.IdentityDigest)) && !known.Contains(entry.DeviceId))] : [];
                byte[][] newRemoved = [.. list.Removed.Where(id => !knownRemoved.Contains(id) && (isCurrent || current.Contains(id)))];
                if (kept.Count == 0 || (newEntries.Length + newRemoved.Length > 0 && kept.Count < MaxLists))
                {
                    kept.Add(list);
                    entries.AddRange(newEntries);
                    known.UnionWith(newEntries.Select(entry => entry.DeviceId));
                    removed.AddRange(newRemoved.Where(knownRemoved.Add));
                }
            }

            // What only the left out lists say does not count, so that the result is the same after the next restart.
            return kept.Count == MaxLists && ordered.Count > MaxLists ? Create(kept) : new AccountDevices([.. kept], [.. entries], [.. removed]);
        }

        /// <summary>Returns this instance when the lists say nothing new.</summary>
        public AccountDevices Add(IEnumerable<DeviceList> lists)
        {
            AccountDevices next = Create(Lists.Concat(lists));
            return CryptoHelpers.ConstantTimeEquals(next.Id, Id) ? this : next;
        }

        /// <summary>Signs a list that replaces all others.</summary>
        /// <param name="suite">The cipher suite.</param>
        /// <param name="accountKey">The key of the account.</param>
        /// <param name="now">The current time.</param>
        /// <param name="entries">The devices of the account from now on. The others that the lists contain are named as removed.</param>
        /// <param name="startsAgain">Whether devices do not count any more that are only in a list that is not known here.</param>
        public AccountDevices Sign(SuiteContext suite, AsymmetricKeyPair accountKey, long now, IReadOnlyCollection<DeviceEntry> entries, bool startsAgain = false)
        {
            long version = Math.Max(now, Newest.Version + 1);
            byte[][] removed = [.. _removed, .. Entries.Except(entries).Select(entry => DeviceEntry.GetRemovedId(entry.IdentityDigest))];
            if (removed.Length > DeviceList.MaxRemoved)
            {
                // A new start removes everything that the list does not contain, without naming it. But somebody else can start again without knowing of this, and with a device that was just removed.
                startsAgain = true;
                removed = removed[^DeviceList.MaxKeptRemoved..];
            }

            return Create([DeviceList.Sign(suite, accountKey, version, startsAgain ? version : Newest.Start, entries, removed), .. Lists]);
        }

        public bool WasRemoved(byte[] identityDigest)
        {
            return _removed.Contains(DeviceEntry.GetRemovedId(identityDigest), RemovedIdComparer.Instance);
        }

        public bool Contains(byte[] identityDigest)
        {
            return FindDevice(identityDigest) != null;
        }

        public uint? FindDevice(byte[] identityDigest)
        {
            return Entries.FirstOrDefault(entry => CryptoHelpers.ConstantTimeEquals(entry.IdentityDigest, identityDigest))?.DeviceId;
        }

        public byte[]? FindIdentity(uint deviceId)
        {
            return Entries.FirstOrDefault(entry => entry.DeviceId == deviceId)?.IdentityDigest;
        }

        public bool HasSameDevicesAs(AccountDevices? other)
        {
            return other != null && Entries.Count == other.Entries.Count && !Entries.Except(other.Entries).Any();
        }

        public static void WriteLists(WireWriter writer, IReadOnlyCollection<DeviceList> lists)
        {
            writer.Byte((byte)lists.Count);
            foreach (DeviceList list in lists)
            {
                writer.Vector(list.ToBytes());
            }
        }

        public static DeviceList[] ReadLists(WireReader reader)
        {
            int count = reader.Byte();
            if (count > MaxLists)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "There are too many device lists.");
            }

            DeviceList[] lists = new DeviceList[count];
            for (int i = 0; i < count; i++)
            {
                lists[i] = DeviceList.Read(reader.Vector());
            }

            return lists.Skip(1).All(list => list.AccountKey.AsSpan().SequenceEqual(lists[0].AccountKey))
                ? lists
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The device lists belong to different accounts.");
        }

        private static byte[] GetId(DeviceList[] lists)
        {
            return Kdf.Hash([.. lists.SelectMany(list => list.Id)])[..DeviceList.IdSize];
        }

        /// <summary>Compares identifiers of removed devices. They are hashes, so their first bytes are as good as any other hash code.</summary>
        private sealed class RemovedIdComparer : IEqualityComparer<byte[]>
        {
            public static RemovedIdComparer Instance { get; } = new();

            public bool Equals(byte[]? x, byte[]? y)
            {
                return x.AsSpan().SequenceEqual(y);
            }

            public int GetHashCode(byte[] obj)
            {
                return BitConverter.ToInt32(obj, 4);
            }
        }
    }
}
#endif
