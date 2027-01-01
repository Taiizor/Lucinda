// <copyright file="LabelState.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Trees;

namespace Lucinda.KeyTransparency.Protocol
{
    /// <summary>What a user remembers about a label, so that the log cannot withdraw a version.</summary>
    internal class LabelState
    {
        /// <summary>Gets the monitoring map of section 8.2: a position, and a version that exists there.</summary>
        public SortedDictionary<ulong, uint> Map { get; private init; } = [];

        /// <summary>Gets the entries of the map that a request can contain.</summary>
        public virtual IEnumerable<KeyValuePair<ulong, uint>> ProvenMap => Map;

        /// <summary>Gets the versions that the proofs of the log can look up.</summary>
        public Dictionary<uint, VersionData> Versions { get; private init; } = [];

        public static LabelState Read(WireReader reader)
        {
            LabelState state = new();
            state.ReadContent(reader);
            return state;
        }

        public virtual void Write(WireWriter writer)
        {
            writer.Vector([.. Map], 4, (item, entry) => item.UInt64(entry.Key).UInt32(entry.Value))
                .Vector([.. Versions.OrderBy(item => item.Key)], 4, (item, entry) => item.UInt32(entry.Key).Raw(entry.Value.Key).Optional(entry.Value.Commitment).Byte(entry.Value.IsProven ? (byte)1 : (byte)0));
        }

        /// <summary>Returns a copy that an operation can change before it is finished.</summary>
        public LabelState Clone()
        {
            return new LabelState { Map = new SortedDictionary<ulong, uint>(Map), Versions = new Dictionary<uint, VersionData>(Versions) };
        }

        /// <summary>
        /// Adds what an answer says about a version. A version cannot get another value later. What is not proven can be wrong without any fault of the log, and is replaced.
        /// </summary>
        public void Learn(uint version, VersionData data)
        {
            VersionData? known = Versions.GetValueOrDefault(version);
            if (known?.IsProven == true)
            {
                if (data.IsProven && !known.Commitment.AsSpan().SequenceEqual(data.Commitment))
                {
                    throw TransparencyException.Invalid("The log shows another value for a version of the label than before.");
                }

                return;
            }

            if (known?.Commitment == null || data.Commitment != null)
            {
                Versions[version] = data;
            }
        }

        /// <summary>Gets a value indicating whether the state contains something that an answer has said, but not proven.</summary>
        public bool HasUnproven => Versions.Values.Any(data => data.Commitment != null && !data.IsProven);

        /// <summary>Notes which versions an answer has proven.</summary>
        public void Prove(IEnumerable<uint> versions)
        {
            foreach (uint version in versions)
            {
                Versions[version] = Versions[version] with { IsProven = true };
            }
        }

        /// <summary>Begins to monitor a version.</summary>
        public void Watch(ulong position, uint version)
        {
            // Monitoring an older version can have led to the same position before. The newer one counts: otherwise the log could show it once, and take it back.
            Map[position] = Math.Max(version, Map.GetValueOrDefault(position));
            RemoveIncluded();
        }

        /// <summary>Takes over the result of monitoring some entries of the map.</summary>
        public void Replace(IEnumerable<ulong> checkedEntries, IEnumerable<MonitoredVersion> monitored)
        {
            foreach (ulong entry in checkedEntries)
            {
                Map.Remove(entry);
            }

            foreach (MonitoredVersion item in monitored)
            {
                // Another entry that was not checked yet can have a newer version already.
                Map[item.Position] = Math.Max(item.Version, Map.GetValueOrDefault(item.Position));
            }

            RemoveIncluded();
        }

        /// <summary>
        /// Removes entries that do not have a newer version than an earlier one. They are not needed anymore, because the log never removes a version: section 9.1 says so for owners. After
        /// searches, and when the map was only checked in parts, the same is necessary, because the algorithm of section 8.2 would otherwise reject an honest log.
        /// </summary>
        private void RemoveIncluded()
        {
            uint? greatest = null;
            foreach ((ulong position, uint version) in Map.ToArray())
            {
                if (version <= greatest)
                {
                    Map.Remove(position);
                }
                else
                {
                    greatest = version;
                }
            }
        }

        /// <summary>Forgets the versions that no proof can look up anymore.</summary>
        public virtual void Prune()
        {
            Prune(Map.Values);
        }

        protected void Prune(IEnumerable<uint> targets)
        {
            HashSet<uint> needed = [.. targets.Distinct().SelectMany(BinaryLadder.GetVersions), 0];
            foreach (uint version in Versions.Keys.Where(version => !needed.Contains(version)).ToArray())
            {
                Versions.Remove(version);
            }
        }

        protected void ReadContent(WireReader reader)
        {
            foreach ((ulong position, uint version) in reader.Vector(4, 12, item => (item.UInt64(), item.UInt32())))
            {
                Map[position] = version;
            }

            foreach ((uint version, VersionData data) in reader.Vector(4, 38, item => (item.UInt32(), new VersionData(item.Raw(32), item.Optional(32), item.Byte() != 0))))
            {
                if (data.IsProven && data.Commitment == null)
                {
                    throw TransparencyException.Malformed("The state of a label is invalid.");
                }

                Versions[version] = data;
            }
        }
    }

    /// <summary>What the owner of a label remembers.</summary>
    internal sealed class OwnerState : LabelState
    {
        /// <summary>Gets or sets the distinguished entry up to which the owner knows the log, or <c>null</c> when the label is owned since the beginning.</summary>
        public ulong? Verified { get; set; }

        /// <summary>Gets the entries that have added versions, and the greatest version since then. The first one can be <see cref="Verified"/> instead of the actual entry.</summary>
        public List<(ulong Position, uint Version)> History { get; private init; } = [];

        /// <summary>
        /// Gets or sets the state before versions that the log has reported, but not proven yet. When the log cannot prove them, they do not exist, and the owner has to go back: somebody on the
        /// way could have changed the answer.
        /// </summary>
        public OwnerState? BeforeUnproven { get; set; }

        /// <summary>Gets or sets the first entry with a version since <see cref="BeforeUnproven"/>, as the log has told it.</summary>
        public ulong? UnprovenPosition { get; set; }

        /// <summary>
        /// Gets or sets the distinguished entry that the owner has to check before the position of a version is proven. The proof of an update leaves it out. Until then, the version can be older
        /// than the log has said.
        /// </summary>
        public ulong? RequiredEntry { get; set; }

        public uint? GreatestVersion => History.Count == 0 ? null : History[^1].Version;

        /// <summary>
        /// Gets the entries whose positions are certain. The log refuses a request with a wrong one. Then the owner would never get the proof that shows the mistake, and could not go back. The others
        /// do not have to be checked again yet, because the client has just got them.
        /// </summary>
        public override IEnumerable<KeyValuePair<ulong, uint>> ProvenMap => RequiredEntry == null ? Map : Map.Where(entry => entry.Key < UnprovenPosition);

        public static new OwnerState Read(WireReader reader)
        {
            OwnerState state = ReadOne(reader);
            OwnerState[] before = reader.Vector(4, 14, ReadOne);
            state.BeforeUnproven = before.Length <= 1 ? before.SingleOrDefault() : throw TransparencyException.Malformed("The state of a label is invalid.");
            return state;
        }

        private static OwnerState ReadOne(WireReader reader)
        {
            OwnerState state = new();
            state.ReadContent(reader);
            state.Verified = reader.Optional(item => item.UInt64());
            state.History.AddRange(reader.Vector(4, 12, item => (item.UInt64(), item.UInt32())));
            state.UnprovenPosition = reader.Optional(item => item.UInt64());
            state.RequiredEntry = reader.Optional(item => item.UInt64());
            return state;
        }

        public override void Write(WireWriter writer)
        {
            WriteContent(writer);
            OwnerState[] before = BeforeUnproven == null ? [] : [BeforeUnproven];
            writer.Vector(before, 4, (item, state) => state.WriteContent(item));
        }

        private void WriteContent(WireWriter writer)
        {
            base.Write(writer);
            writer.Optional(Verified, (item, position) => item.UInt64(position))
                .Vector(History, 4, (item, entry) => item.UInt64(entry.Position).UInt32(entry.Version))
                .Optional(UnprovenPosition, (item, position) => item.UInt64(position))
                .Optional(RequiredEntry, (item, position) => item.UInt64(position));
        }

        public new OwnerState Clone()
        {
            OwnerState state = new()
            {
                Verified = Verified,
                History = [.. History],
                BeforeUnproven = BeforeUnproven,
                UnprovenPosition = UnprovenPosition,
                RequiredEntry = RequiredEntry,
            };
            foreach ((ulong position, uint version) in Map)
            {
                state.Map.Add(position, version);
            }

            foreach ((uint version, VersionData data) in Versions)
            {
                state.Versions.Add(version, data);
            }

            return state;
        }

        /// <summary>Forgets the earlier state when everything is proven.</summary>
        public void DropProven()
        {
            if ((RequiredEntry == null || Verified >= RequiredEntry)
                && History.TrueForAll(entry => Versions.TryGetValue(entry.Version, out VersionData? data) && data.IsProven))
            {
                BeforeUnproven = null;
                UnprovenPosition = null;
                RequiredEntry = null;
            }
        }

        /// <summary>Returns the version that the label had in an entry after <see cref="Verified"/>.</summary>
        public uint? GetGreatestVersion(ulong position)
        {
            int index = History.FindLastIndex(entry => entry.Position <= position);
            return index < 0 ? null : History[index].Version;
        }

        /// <summary>Notes that the owner has checked the distinguished entries up to this one.</summary>
        public void Verify(ulong position)
        {
            Verified = position;
            uint? version = GetGreatestVersion(position);
            History.RemoveAll(entry => entry.Position <= position);
            if (version is uint greatest)
            {
                History.Insert(0, (position, greatest));
            }
        }

        public override void Prune()
        {
            Prune(Map.Values.Concat(History.Select(entry => entry.Version)));
        }
    }
}
