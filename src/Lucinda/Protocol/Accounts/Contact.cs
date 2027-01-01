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
    /// The newest known device list, or <c>null</c> when only another own device has seen it. It can contain devices that another list names as removed. Use
    /// <see cref="Devices"/> to find out which devices count.
    /// </param>
    /// <remarks>
    /// Two devices that manage an account can change the list without knowing of each other, and then there are two lists. Everybody uses the devices of the newest one. But a removal counts
    /// no matter in which list it is, and a device with the key of the account combines both lists into a new one.
    /// </remarks>
    internal sealed record Contact(string Name, byte[] AccountDigest, DeviceList? List)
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

        /// <summary>Gets a list that is not the newest one, but contains something that the newest one lacks.</summary>
        public DeviceList? Other { get; init; }

        /// <summary>Gets what the devices of the account know.</summary>
        public IReadOnlyDictionary<uint, DeviceKnowledge> Knowledge { get; init; } = new Dictionary<uint, DeviceKnowledge>();

        /// <summary>Gets the devices that any list has named as removed, see <see cref="DeviceEntry.GetRemovedId"/>.</summary>
        public IReadOnlyList<byte[]> Removed { get; init; } = [];

        /// <summary>Gets the devices of the account.</summary>
        public IEnumerable<DeviceEntry> Devices => List?.Entries.Where(entry => !entry.IsIn(Removed)) ?? [];

        /// <summary>Gets the devices that a device with the key of the account puts into the next list.</summary>
        public IEnumerable<DeviceEntry> CombinedDevices => Devices.Concat(MissingDevices(List!, Other, Removed));

        /// <summary>Gets a value indicating whether the newest list lacks something.</summary>
        public bool NeedsSignature => List != null &&
            (Other != null || Devices.Count() < List.Entries.Count || (List.Removed.Count < DeviceList.MaxRemoved && Removed.Any(id => !Contains(List.Removed, id))));

        public static Contact Create(SuiteContext suite, string name, DeviceList devices)
        {
            return new Contact(name, devices.GetAccountDigest(suite), devices) { Removed = devices.Removed };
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
            return new DeviceEntry(identityDigest).IsIn(Removed);
        }

        /// <summary>Changes what is known about a device.</summary>
        public Contact WithKnowledge(uint deviceId, Func<DeviceKnowledge, DeviceKnowledge> change)
        {
            DeviceKnowledge known = Knowledge.GetValueOrDefault(deviceId) ?? DeviceKnowledge.None;
            DeviceKnowledge next = change(known);
            return next == known ? this : this with { Knowledge = new Dictionary<uint, DeviceKnowledge>(Knowledge) { [deviceId] = next } };
        }

        /// <summary>Takes over what a device list of the same account says.</summary>
        public Contact WithDevices(DeviceList? list)
        {
            if (list == null || list.HasSameContentAs(List) || list.HasSameContentAs(Other))
            {
                return this;
            }

            bool isNewer = list.IsNewerThan(List);
            DeviceList newest = isNewer ? list : List!;
            DeviceList[] candidates = [.. new[] { isNewer ? List : list, Other }.OfType<DeviceList>()];
            List<byte[]> all = [.. Removed];
            all.AddRange(list.Removed.Where(id => !Contains(all, id)));

            // When the account has started again after a list, devices that only this list contains do not belong to it any more.
            foreach (DeviceEntry entry in candidates.Where(candidate => candidate.Version < newest.Start).SelectMany(candidate => MissingDevices(newest, candidate, all)).ToArray())
            {
                all.Add(DeviceEntry.GetRemovedId(entry.IdentityDigest));
            }

            byte[][] removed = [.. all.TakeLast(DeviceList.MaxRemoved)];
            DeviceList? other = null;
            foreach (DeviceList candidate in candidates)
            {
                if (candidate.IsNewerThan(other) &&
                    (MissingDevices(newest, candidate, removed).Any() || candidate.Removed.Any(id => !Contains(newest.Removed, id))))
                {
                    other = candidate;
                }
            }

            Contact next = this with { List = newest, Other = other, Removed = removed };
            bool isChanged = isNewer || next.Devices.Count() != Devices.Count();
            return !isChanged && other == Other && removed.Length == Removed.Count
                ? this
                : next with
                {
                    HasNewDevices = HasNewDevices || isChanged,
                    Knowledge = Describe(next, tellsOther: other != null && other != Other),
                };
        }

        /// <summary>Keeps what is known about the remaining devices. When there are two lists now, all devices should get the second one as well, because one of them may be able to combine both.</summary>
        private Dictionary<uint, DeviceKnowledge> Describe(Contact next, bool tellsOther)
        {
            Dictionary<uint, DeviceKnowledge> knowledge = [];
            foreach (uint deviceId in next.Devices.Select(entry => entry.DeviceId))
            {
                DeviceKnowledge? known = Knowledge.GetValueOrDefault(deviceId);
                if (known != null || tellsOther)
                {
                    knowledge.Add(deviceId, (known ?? DeviceKnowledge.None) with { NeedsList = tellsOther || known?.NeedsList == true });
                }
            }

            return knowledge;
        }

        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            writer
                .Text(Name)
                .Raw(AccountDigest)
                .Optional(List?.ToBytes())
                .Optional(Other?.ToBytes())
                .Bool(IsVerified)
                .Optional(VerifiedBy)
                .Optional(ReportedBy)
                .Optional(Pending?.ToBytes())
                .Bool(HasNewDevices)
                .UInt32((uint)Knowledge.Count);
            foreach (KeyValuePair<uint, DeviceKnowledge> pair in Knowledge)
            {
                writer.UInt32(pair.Key).Optional(pair.Value.OwnList).Optional(pair.Value.SentList).Bool(pair.Value.NeedsList);
            }

            writer.UInt32((uint)Removed.Count);
            foreach (byte[] id in Removed)
            {
                writer.Raw(id);
            }

            return writer.ToArray();
        }

        public static Contact Deserialize(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            suite.ReadHeader(reader);
            string name = reader.Text(int.MaxValue);
            byte[] digest = reader.Raw(PublicIdentity.DigestSize);
            DeviceList? list = ReadList(reader);
            DeviceList? other = ReadList(reader);
            bool isVerified = reader.Bool();
            byte[]? verifiedBy = reader.Optional();
            byte[]? reportedBy = reader.Optional();
            DeviceList? pending = ReadList(reader);
            bool hasNewDevices = reader.Bool();
            Dictionary<uint, DeviceKnowledge> knowledge = [];
            for (int i = reader.Count(7); i > 0; i--)
            {
                if (!knowledge.TryAdd(reader.UInt32(), new DeviceKnowledge(reader.Optional(), reader.Optional(), reader.Bool())))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The contact contains a device twice.");
                }
            }

            byte[][] removed = new byte[reader.Count(DeviceEntry.RemovedIdSize)][];
            for (int i = 0; i < removed.Length; i++)
            {
                removed[i] = reader.Raw(DeviceEntry.RemovedIdSize);
            }

            reader.End();
            return new Contact(name, digest, list)
            {
                Other = other,
                IsVerified = isVerified,
                VerifiedBy = verifiedBy,
                ReportedBy = reportedBy,
                Pending = pending,
                HasNewDevices = hasNewDevices,
                Knowledge = knowledge,
                Removed = removed,
            };
        }

        private static DeviceList? ReadList(WireReader reader)
        {
            byte[]? list = reader.Optional();
            return list == null ? null : DeviceList.Read(list);
        }

        private static IEnumerable<DeviceEntry> MissingDevices(DeviceList newest, DeviceList? other, IReadOnlyList<byte[]> removed)
        {
            return other == null ? [] : other.Entries.Where(entry => !entry.IsIn(removed) && !newest.Entries.Contains(entry));
        }

        private static bool Contains(IReadOnlyList<byte[]> ids, byte[] id)
        {
            return ids.Any(other => other.AsSpan().SequenceEqual(id));
        }
    }

    /// <summary>What a device of an account knows about the lists of both accounts. The values are <see cref="DeviceList.Id"/>.</summary>
    /// <param name="OwnList">The list of the local account that the device has.</param>
    /// <param name="SentList">The list of its own account in the last message of the device, or <c>null</c> when it had none, because it knows that the local device has the same one.</param>
    /// <param name="NeedsList">Whether the next message to the device should contain a list of its own account.</param>
    internal sealed record DeviceKnowledge(byte[]? OwnList, byte[]? SentList, bool NeedsList)
    {
        public static DeviceKnowledge None { get; } = new(null, null, false);

        public bool Equals(DeviceKnowledge? other)
        {
            return other != null && NeedsList == other.NeedsList
                && CryptoHelpers.ConstantTimeEquals(OwnList, other.OwnList) && CryptoHelpers.ConstantTimeEquals(SentList, other.SentList);
        }

        public override int GetHashCode()
        {
            return HashCode.Combine(OwnList?[0], SentList?[0], NeedsList);
        }
    }
}
#endif
