// <copyright file="CombinedTree.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Trees
{
    /// <summary>What a series of lookups in one entry says about the greatest version, compared with the target version.</summary>
    internal enum LadderOutcome
    {
        Less,
        Equal,
        Greater,
    }

    /// <summary>
    /// The algorithms of the draft that walk through the log. They exist only once: the log runs them with its own data and writes down everything they ask for, and users run them
    /// with the result. Both therefore agree about the meaning of every value, which the proofs do not say, see appendix C.
    /// </summary>
    internal abstract class CombinedTree(TransparencyConfiguration configuration, ulong size, ulong? previousSize)
    {
        // The results of all lookups, from which some of the next ones follow.
        private readonly List<(ulong Entry, uint Version, bool IsIncluded)> _results = [];

        /// <summary>The series of lookups in the prefix tree of one entry.</summary>
        protected interface ILookups
        {
            /// <summary>Returns whether the tree contains a version.</summary>
            bool Next(uint version);

            /// <summary>Has to be called after the last lookup.</summary>
            void End();
        }

        public TransparencyConfiguration Configuration { get; } = configuration;

        /// <summary>Gets the number of entries.</summary>
        public ulong Size { get; } = size;

        /// <summary>Gets the number of entries when the user has seen the log before.</summary>
        public ulong? PreviousSize { get; } = previousSize;

        public ulong LastTimestamp => GetTimestamp(Size - 1);

        /// <summary>Section 4.2. This comes before every other algorithm.</summary>
        public void UpdateView()
        {
            List<ulong> frontier = ImplicitSearchTree.GetFrontier(Size);
            if (PreviousSize is ulong previous)
            {
                foreach (ulong entry in GetAncestorsToTheRight(previous - 1))
                {
                    GetTimestamp(entry);
                }
            }

            foreach (ulong entry in frontier)
            {
                // Those that the user knows already, or that the loop above has asked for, are not provided again.
                GetTimestamp(entry);
            }
        }

        /// <summary>Section 6.1. This asks for the timestamps of the entries above the entry, until one of them is not distinguished.</summary>
        public bool IsDistinguished(ulong entry)
        {
            if (entry >= Size)
            {
                return false;
            }

            ulong left = 0;
            ulong right = LastTimestamp;
            ulong current = ImplicitSearchTree.Root(Size);
            while (right - left >= Configuration.Window)
            {
                if (current == entry)
                {
                    return true;
                }

                if (entry < current)
                {
                    right = GetTimestamp(current);
                    current = ImplicitSearchTree.Left(current);
                }
                else
                {
                    left = GetTimestamp(current);
                    current = ImplicitSearchTree.Right(current, Size);
                }
            }

            return false;
        }

        /// <summary>Returns the rightmost distinguished entry, which is always on the frontier, or <c>null</c> when there is none.</summary>
        public ulong? GetRightmostDistinguished()
        {
            ulong? result = null;
            foreach (ulong entry in ImplicitSearchTree.GetFrontier(Size))
            {
                if (!IsDistinguished(entry))
                {
                    break;
                }

                result = entry;
            }

            return result;
        }

        /// <summary>Section 7.1</summary>
        public bool IsExpired(ulong entry)
        {
            return Configuration.Lifetime is ulong lifetime && LastTimestamp - GetTimestamp(entry) >= lifetime;
        }

        /// <summary>Section 6.3. Returns the leftmost inspected entry that contains the version.</summary>
        public ulong SearchGreatest(uint version)
        {
            ulong? start = GetRightmostDistinguished();
            ulong? terminal = null;
            foreach (ulong entry in ImplicitSearchTree.GetFrontier(Size).SkipWhile(entry => entry < start))
            {
                LadderOutcome outcome = SearchLadder(entry, version, FindKnownResult);
                if (outcome == LadderOutcome.Greater)
                {
                    Reject("The log has a newer version than it claims.");
                }

                if (outcome == LadderOutcome.Equal)
                {
                    terminal ??= entry;
                }
                else if (entry == Size - 1)
                {
                    Reject("The newest entry of the log does not have the claimed version.");
                }
            }

            // An accepted last entry has the version.
            return terminal ?? Size - 1;
        }

        /// <summary>Section 7.2. Returns the entry that proves the version.</summary>
        public ulong SearchFixed(uint version)
        {
            const string Expired = "This version of the label has expired.";
            List<(ulong Entry, LadderOutcome? Outcome)> inspected = [];
            ulong current = ImplicitSearchTree.Root(Size);
            while (true)
            {
                LadderOutcome? outcome = IsExpiredEntry(current) ? null : SearchLadder(current, version, FindKnownResult);
                inspected.Add((current, outcome));
                if (outcome == LadderOutcome.Equal)
                {
                    bool isOwnerAware = !inspected.Exists(item => item.Outcome == null)
                        || IsDistinguished(current)
                        || inspected.Exists(item => item.Entry < current && item.Outcome != null && IsDistinguished(item.Entry));
                    if (!isOwnerAware)
                    {
                        Reject(Expired, CryptoErrorCode.General);
                    }

                    return current;
                }

                // Expired entries are treated like those without the version.
                if (outcome == LadderOutcome.Greater)
                {
                    if (!ImplicitSearchTree.HasLeft(current))
                    {
                        break;
                    }

                    current = ImplicitSearchTree.Left(current);
                }
                else
                {
                    if (!ImplicitSearchTree.HasRight(current, Size))
                    {
                        break;
                    }

                    current = ImplicitSearchTree.Right(current, Size);
                }
            }

            List<ulong> candidates = [.. inspected.Where(item => item.Outcome == LadderOutcome.Greater).Select(item => item.Entry)];
            if (candidates.Count == 0)
            {
                throw TransparencyException.Invalid("This version of the label does not exist.");
            }

            ulong terminal = candidates.Min();
            if (inspected.Exists(item => item.Outcome == null) &&
                !inspected.Exists(item => item.Entry < terminal && item.Outcome != null && IsDistinguished(item.Entry)))
            {
                Reject(Expired, CryptoErrorCode.General);
            }

            if (!LookUp(terminal, [version]))
            {
                Reject("This version of the label does not exist.");
            }

            return terminal;

            bool IsExpiredEntry(ulong entry)
            {
                // The timestamp is part of the proof even when entries never expire.
                GetTimestamp(entry);
                return IsExpired(entry);
            }
        }

        /// <summary>
        /// Section 8.2. Moves the entries of a monitoring map up in the tree, and verifies that no version has disappeared.
        /// </summary>
        /// <param name="map">The greatest version that is proven to exist, by entry.</param>
        /// <param name="isOwner">Whether the algorithm for owners follows, which checks distinguished entries itself.</param>
        /// <param name="start">The entry up to which the owner has checked the distinguished entries.</param>
        /// <returns>The new map. An entry has a second position when a distinguished entry was left to the algorithm for owners.</returns>
        public List<MonitoredVersion> Monitor(IReadOnlyDictionary<ulong, uint> map, bool isOwner, ulong? start)
        {
            List<MonitoredVersion> result = [];
            Dictionary<ulong, uint> ladders = [];
            foreach ((ulong position, uint version) in map.OrderByDescending(item => item.Key))
            {
                if (IsDistinguished(position))
                {
                    continue;
                }

                List<ulong> entries = [];
                ulong? skipped = null;
                foreach (ulong entry in GetAncestorsToTheRight(position))
                {
                    if (!IsDistinguished(entry))
                    {
                        entries.Add(entry);
                        continue;
                    }

                    if (isOwner && (start == null || position >= start))
                    {
                        skipped = entry;
                    }
                    else
                    {
                        entries.Add(entry);
                    }

                    break;
                }

                ulong current = position;
                bool isSuperseded = false;
                foreach (ulong entry in entries)
                {
                    if (map.TryGetValue(entry, out uint other) || ladders.TryGetValue(entry, out other))
                    {
                        isSuperseded = true;
                        if (other <= version)
                        {
                            Reject("A later entry of the log has an older version.");
                        }

                        break;
                    }

                    if (!LookUp(entry, BinaryLadder.GetVersions(version).Where(item => item <= version)))
                    {
                        Reject("The log does not contain a version anymore that it has shown before.");
                    }

                    ladders.Add(entry, version);
                    current = entry;
                }

                if (!isSuperseded && !IsDistinguished(current))
                {
                    result.Add(new MonitoredVersion(current, version, skipped));
                }
            }

            return result;
        }

        /// <summary>The first algorithm of section 8.3. Returns the entries whose greatest versions the log has to tell.</summary>
        public List<ulong> GetOwnerEntries(ulong start)
        {
            List<ulong> ancestors = ImplicitSearchTree.GetAncestors(start, Size);
            foreach (ulong entry in ancestors)
            {
                GetTimestamp(entry);
            }

            GetTimestamp(start);
            if (!IsDistinguished(start) || IsExpired(start))
            {
                throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The starting position must be a distinguished entry that has not expired.");
            }

            ancestors.Reverse();
            return [start, .. ancestors.Where(entry => entry < start).TakeWhile(entry => !IsExpired(entry))];
        }

        /// <summary>Verifies the greatest version of an entry without the results of other entries. <c>null</c> means that the label does not exist.</summary>
        public void VerifyGreatest(ulong entry, uint? version)
        {
            VerifyGreatest(entry, version, _ => null);
        }

        /// <summary>
        /// The second algorithm of section 8.3. Visits the distinguished entries from left to right.
        /// </summary>
        /// <param name="start">The entry up to which the owner has checked the log.</param>
        /// <param name="getGreatest">Returns the version that an entry should have.</param>
        /// <param name="isStop">Whether the log ends its answer before an entry.</param>
        /// <param name="verified">Receives every entry that was checked.</param>
        /// <returns><c>false</c> when the log has ended its answer early.</returns>
        public bool MonitorOwned(ulong? start, Func<ulong, uint?> getGreatest, Func<ulong, bool> isStop, Action<ulong> verified)
        {
            return Visit(ImplicitSearchTree.Root(Size), 0, LastTimestamp);

            bool Visit(ulong entry, ulong left, ulong right)
            {
                if (right - left < Configuration.Window)
                {
                    return true;
                }

                if (start == null || entry > start)
                {
                    if (ImplicitSearchTree.HasLeft(entry) && !Visit(ImplicitSearchTree.Left(entry), left, GetTimestamp(entry)))
                    {
                        return false;
                    }

                    if (isStop(entry))
                    {
                        return false;
                    }

                    VerifyGreatest(entry, getGreatest(entry));
                    verified(entry);
                }

                return !ImplicitSearchTree.HasRight(entry, Size) || Visit(ImplicitSearchTree.Right(entry, Size), GetTimestamp(entry), right);
            }
        }

        /// <summary>
        /// Section 9.1. Verifies that an entry has added some versions of a label, and that nothing was added before it.
        /// </summary>
        /// <param name="position">The entry.</param>
        /// <param name="previous">The greatest version before the entry.</param>
        /// <param name="previousPosition">The entry that has added the greatest version before.</param>
        /// <param name="count">The number of new versions.</param>
        /// <param name="getGreatest">Returns the greatest version of an entry that is distinguished, and before the new one.</param>
        public void VerifyUpdate(ulong position, uint? previous, ulong? previousPosition, uint count, Func<ulong, uint?> getGreatest)
        {
            uint first = previous + 1 ?? 0;
            uint greatest = first + count - 1;
            HashSet<uint> known = [];
            if (position > 0 && !IsDistinguished(position - 1))
            {
                List<ulong> frontier = ImplicitSearchTree.GetFrontier(position);
                int index = frontier.FindIndex(entry => !IsDistinguished(entry));
                uint? before = index > 0 ? getGreatest(frontier[index - 1]) : null;
                foreach (ulong entry in frontier.Skip(index))
                {
                    // An entry before the one that has added the previous version is not inspected, but the next ones do not repeat what it would have shown.
                    HashSet<uint> inclusions = previous is uint target ? BinaryLadder.GetInclusions(target, before) : [];
                    if (previousPosition == null || entry > previousPosition)
                    {
                        VerifyGreatest(entry, previous, version => inclusions.Contains(version) ? true : null);
                        before = previous;
                    }
                    else
                    {
                        before = getGreatest(entry);
                    }
                }

                known = previous is uint last ? BinaryLadder.GetInclusions(last, last) : [];
            }

            List<uint> ladder = BinaryLadder.GetVersions(greatest);
            if (!IsDistinguished(position))
            {
                VerifyGreatest(position, greatest, version => known.Contains(version) ? true : null);
            }

            List<uint> others = [.. Enumerable.Range(0, (int)count).Select(index => first + (uint)index).Except(ladder)];
            if (others.Count > 0 && !LookUp(position, others))
            {
                Reject("The log has not stored a new version.");
            }
        }

        /// <summary>
        /// Section 10.1. Visits the recent distinguished entries from right to left.
        /// </summary>
        /// <param name="stop">The newest entry that the user knows already.</param>
        /// <param name="maximum">The number of entries that are recent.</param>
        public List<ulong> GetRecentDistinguished(ulong? stop, int maximum)
        {
            List<ulong> entries = [];
            Visit(ImplicitSearchTree.Root(Size), 0, LastTimestamp);
            return entries;

            void Visit(ulong entry, ulong left, ulong right)
            {
                if (right - left < Configuration.Window)
                {
                    return;
                }

                ulong timestamp = GetTimestamp(entry);
                if (ImplicitSearchTree.HasRight(entry, Size))
                {
                    Visit(ImplicitSearchTree.Right(entry, Size), timestamp, right);
                }

                if (entry <= stop || entries.Count >= maximum || IsExpired(entry))
                {
                    return;
                }

                entries.Add(entry);
                if (ImplicitSearchTree.HasLeft(entry))
                {
                    Visit(ImplicitSearchTree.Left(entry), left, timestamp);
                }
            }
        }

        /// <summary>Is called when the log does not prove what it should. Only tests continue afterwards, to imitate a dishonest log.</summary>
        protected virtual void Reject(string message, CryptoErrorCode code = CryptoErrorCode.AuthenticationFailed)
        {
            throw new TransparencyException(code, message);
        }

        /// <summary>Returns the timestamp of an entry.</summary>
        protected abstract ulong GetTimestamp(ulong entry);

        /// <summary>Begins a series of lookups in the prefix tree of an entry. Each series is a proof of its own.</summary>
        protected abstract ILookups BeginLookups(ulong entry);

        /// <summary>Returns the entries above an entry that are to its right, from left to right.</summary>
        private List<ulong> GetAncestorsToTheRight(ulong entry)
        {
            List<ulong> ancestors = ImplicitSearchTree.GetAncestors(entry, Size).FindAll(ancestor => ancestor > entry);
            ancestors.Reverse();
            return ancestors;
        }

        /// <summary>Section 6.2. A version that exists in an earlier entry exists in this one, and one that does not exist in a later entry does not exist in this one.</summary>
        private bool? FindKnownResult(ulong entry, uint version)
        {
            return _results.Exists(result => result.Version == version && result.IsIncluded && result.Entry < entry)
                ? true
                : _results.Exists(result => result.Version == version && !result.IsIncluded && result.Entry > entry) ? false : null;
        }

        private LadderOutcome SearchLadder(ulong entry, uint target, Func<ulong, uint, bool?> findKnownResult)
        {
            ILookups lookups = BeginLookups(entry);
            LadderOutcome outcome = LadderOutcome.Equal;
            foreach (uint version in BinaryLadder.GetVersions(target))
            {
                bool isIncluded = findKnownResult(entry, version) ?? lookups.Next(version);
                _results.Add((entry, version, isIncluded));
                if (isIncluded != version <= target)
                {
                    outcome = isIncluded ? LadderOutcome.Greater : LadderOutcome.Less;
                    break;
                }
            }

            lookups.End();
            return outcome;
        }

        private void VerifyGreatest(ulong entry, uint? version, Func<uint, bool?> findKnownResult)
        {
            LadderOutcome outcome = SearchLadder(entry, version ?? 0, (_, item) => findKnownResult(item));
            if (outcome != (version == null ? LadderOutcome.Less : LadderOutcome.Equal))
            {
                Reject(outcome == LadderOutcome.Less
                    ? "An entry of the log lacks a version of the label that it should have."
                    : "An entry of the log has a version of the label that its owner does not know.");
            }
        }

        /// <summary>Looks up versions, and returns whether all of them exist.</summary>
        private bool LookUp(ulong entry, IEnumerable<uint> versions)
        {
            ILookups lookups = BeginLookups(entry);
            bool areIncluded = true;
            foreach (uint version in versions)
            {
                areIncluded &= lookups.Next(version);
            }

            lookups.End();
            return areIncluded;
        }
    }

    /// <summary>A version that a user monitors, section 8.2.</summary>
    /// <param name="Position">An entry that has the version.</param>
    /// <param name="Version">The version.</param>
    /// <param name="Skipped">The distinguished entry above it that the algorithm for owners has to check.</param>
    internal sealed record MonitoredVersion(ulong Position, uint Version, ulong? Skipped);
}
