// <copyright file="TransparencyClient.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;
using System.Numerics;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// Verifies the answers of a log. An error means that the answer must not be used. <see cref="CryptoErrorCode.InvalidFormat"/> means that it is not an answer of a log at all, and
    /// <see cref="CryptoErrorCode.AuthenticationFailed"/> that it proves something else than it claims: the log, or somebody between, could be dishonest.
    /// </summary>
    /// <remarks>
    /// The protection depends on what the client remembers. Store <see cref="Export"/> after every answer, and restore it with <see cref="Import"/>: a client that starts anew accepts
    /// every log that has the right signature. All members are thread-safe.
    /// </remarks>
    public sealed class TransparencyClient
    {
        /// <summary>The number of distinguished entries that count as recent, section 10.1. This is the maximum that the draft recommends.</summary>
        internal const int RecentEntries = 10;

        /// <summary>
        /// An answer can have 255 timestamps and as many proofs. This is how many of them the monitoring map and the newest entries may need. The rest is for the distinguished entries of an owner.
        /// </summary>
        internal const int MaximumProofSize = 200;

        /// <summary>Each pending credential needs some kilobytes. A contact who sends one after the other must not fill the memory.</summary>
        internal const int MaximumPendingPerLabel = 10;
        internal const int MaximumPending = 1000;

        private const byte StateVersion = 1;
        private static readonly IReadOnlyDictionary<uint, VersionData> NoVersions = new Dictionary<uint, VersionData>();

        private readonly object _lock = new();
        private readonly Func<DateTimeOffset> _clock;
        private readonly SortedDictionary<string, LabelState> _contacts = new(StringComparer.Ordinal);
        private readonly SortedDictionary<string, OwnerState> _owned = new(StringComparer.Ordinal);
        private RetainedTree? _tree;
        private TreeHead? _head;
        private AuditorTreeHead? _auditorHead;
        private List<RetainedTree> _distinguished = [];
        private List<PendingCredential> _pending = [];

        /// <summary>Initializes a new instance of the <see cref="TransparencyClient"/> class that has never seen the log.</summary>
        /// <param name="configuration">The configuration of the log.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public TransparencyClient(TransparencyConfiguration configuration, Func<DateTimeOffset>? clock = null)
        {
            ArgumentNullException.ThrowIfNull(configuration);
            Configuration = configuration;
            _clock = clock ?? (() => DateTimeOffset.UtcNow);
        }

        /// <summary>Gets the configuration of the log.</summary>
        public TransparencyConfiguration Configuration { get; }

        /// <summary>Gets the labels that the application has to monitor with <see cref="CreateMonitorRequest"/>, about as often as <see cref="TransparencyConfiguration.ReasonableMonitoringWindow"/> says.</summary>
        public IReadOnlyList<string> MonitoredLabels => Locked<IReadOnlyList<string>>(() => [.. _contacts.Keys]);

        /// <summary>Gets the labels that the user owns. The application has to monitor them with <see cref="CreateOwnerMonitorRequest"/>.</summary>
        public IReadOnlyList<string> OwnedLabels => Locked<IReadOnlyList<string>>(() => [.. _owned.Keys]);

        /// <summary>Gets the positions of the recent distinguished entries from <see cref="ProcessDistinguishedResponse"/>, from the oldest to the newest.</summary>
        public IReadOnlyList<ulong> DistinguishedPositions => Locked<IReadOnlyList<ulong>>(() => [.. _distinguished.Select(tree => tree.Size - 1)]);

        /// <summary>
        /// Gets the credentials that are not confirmed yet. Call <see cref="CreateDistinguishedRequest"/> regularly: this confirms some of them, and shows which ones need more, and which ones
        /// the log contradicts.
        /// </summary>
        public IReadOnlyList<TransparencyPendingCredential> PendingCredentials => Locked<IReadOnlyList<TransparencyPendingCredential>>(() =>
            [.. _pending.Select(item => new TransparencyPendingCredential(item.Label, item.Version, [.. item.Data], FindConfirmation(item)?.Size - 1, IsContradicted(item), item.Tree.Frontier[^1].Timestamp))]);

        /// <summary>Restores a client.</summary>
        /// <param name="configuration">The configuration of the log.</param>
        /// <param name="state">The data from <see cref="Export"/>.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public static CryptoResult<TransparencyClient> Import(TransparencyConfiguration configuration, byte[] state, Func<DateTimeOffset>? clock = null)
        {
            return Operation.Run(() =>
            {
                TransparencyClient client = new(Operation.Required(configuration), clock);
                WireReader reader = new(Operation.Required(state));
                client.Read(reader);
                reader.End();
                return client;
            });
        }

        /// <summary>
        /// Returns everything that the client remembers. It contains no keys, but reveals whom the user has searched, and a change could hide an attack. Store it encrypted.
        /// </summary>
        public byte[] Export()
        {
            return Locked(() =>
            {
                WireWriter writer = new WireWriter().Byte(StateVersion).Raw(SuiteAlgorithms.Hash(Configuration.Encoded));
                writer.Byte(_tree == null ? (byte)0 : (byte)1);
                _tree?.Write(writer);
                _head?.Write(writer);
                writer.Byte(_auditorHead == null ? (byte)0 : (byte)1);
                _auditorHead?.Write(writer);
                return writer
                    .Vector(_distinguished, 1, (item, tree) => tree.Write(item))
                    .Vector(_pending, 4, (item, credential) => credential.Write(item))
                    .Vector(_contacts, 4, (item, contact) => contact.Value.Write(item.Opaque(LabelValue.Encode(contact.Key), 1)))
                    .Vector(_owned, 4, (item, owned) => owned.Value.Write(item.Opaque(LabelValue.Encode(owned.Key), 1)))
                    .ToArray();
            });
        }

        /// <summary>Creates a request for the value of a label.</summary>
        /// <param name="label">The label, for example a user name.</param>
        /// <param name="version">The version, or <c>null</c> for the newest one.</param>
        public CryptoResult<TransparencyRequest> CreateSearchRequest(string label, uint? version = null)
        {
            return Run(() => new TransparencyRequest(TransparencyRequestType.Search, _tree?.Size, TransparencyRequest.CheckLabel(label)) { Version = version });
        }

        /// <summary>Verifies the answer to a search.</summary>
        /// <param name="request">The request from <see cref="CreateSearchRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        public CryptoResult<TransparencySearchResult> ProcessSearchResponse(TransparencyRequest request, byte[] response)
        {
            return Run(() =>
            {
                SearchResponse answer = Read(request, TransparencyRequestType.Search, response, reader => SearchResponse.Read(reader, Configuration, request.Version == null));
                string label = request.Label;
                uint version = answer.Version ?? request.Version!.Value;
                Dictionary<uint, VersionData> versions = ReadLadder(label, version, answer.Opening, answer.Value, answer.BinaryLadder);
                CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, versions);
                ulong terminal = request.Version == null ? tree.SearchGreatest(version) : tree.SearchFixed(version);
                ulong? distinguished = tree.GetRightmostDistinguished();
                VerifiedTree verified = Finish(tree, answer.Head);

                // The owner of the label checks distinguished entries. Until there is one after the entry, the user has to make sure that the version does not disappear.
                bool requiresMonitoring = Configuration.Mode == TransparencyDeploymentMode.ContactMonitoring && (distinguished == null || terminal > distinguished);
                _contacts.TryGetValue(label, out LabelState? contact);
                if (request.Version == null && contact?.Map.Values.Any(item => item > version) == true)
                {
                    throw TransparencyException.Invalid("The log has shown a newer version of the label before.");
                }

                LabelState state = contact?.Clone() ?? new LabelState();
                foreach ((uint item, VersionData data) in versions)
                {
                    // The log also sends commitments to versions that are newer than the one of the search, and may not prove them.
                    bool isProven = verified.ProvenVersions.Contains(item);
                    state.Learn(item, new VersionData(data.Key, isProven || item <= version ? data.Commitment : null, isProven));
                }

                if (requiresMonitoring && !state.Map.ContainsValue(version))
                {
                    state.Watch(terminal, version);
                }

                Commit(tree, verified, answer.Head);
                SetContact(label, state);
                bool requiresAudit = Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing && !(terminal < _auditorHead?.Size);
                return new TransparencySearchResult(label, version, answer.Value.Value, requiresMonitoring, requiresAudit);
            });
        }

        /// <summary>Creates a request that checks whether the log still contains what a search has found.</summary>
        /// <param name="label">One of the <see cref="MonitoredLabels"/>.</param>
        public CryptoResult<TransparencyRequest> CreateMonitorRequest(string label)
        {
            return Run(() => new TransparencyRequest(TransparencyRequestType.Monitor, _tree?.Size, TransparencyRequest.CheckLabel(label))
            {
                Entries = ToEntries(GetContact(label)),
            });
        }

        /// <summary>Verifies the answer to a request that monitors a label.</summary>
        /// <param name="request">The request from <see cref="CreateMonitorRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        /// <returns>
        /// Whether the label has to be monitored further. After an error with <see cref="CryptoErrorCode.AuthenticationFailed"/>, warn the user, and search the label again. When the client has got something
        /// before that the log did not prove, it forgets the label, because somebody could have changed that answer on the way.
        /// </returns>
        public CryptoResult<bool> ProcessMonitorResponse(TransparencyRequest request, byte[] response)
        {
            return Run(() =>
            {
                try
                {
                    return ProcessMonitor(request, response);
                }
                catch (TransparencyException ex) when (ex.Code == CryptoErrorCode.AuthenticationFailed && _contacts.GetValueOrDefault(request.Label)?.HasUnproven == true)
                {
                    _contacts.Remove(request.Label);
                    throw TransparencyException.Invalid(ex.Message + " An earlier answer could be wrong as well. The client has forgotten it.");
                }
            });
        }

        private bool ProcessMonitor(TransparencyRequest request, byte[] response)
        {
            ProofResponse answer = Read(request, TransparencyRequestType.Monitor, response, reader => ProofResponse.Read(reader, Configuration));
            LabelState state = GetContact(request.Label).Clone();
            CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, state.Versions);
            Dictionary<ulong, uint> map = GetRequested(request, state);
            List<MonitoredVersion> monitored = tree.Monitor(map, isOwner: false, start: null);
            VerifiedTree verified = Finish(tree, answer.Head);

            state.Prove(verified.ProvenVersions);
            state.Replace(map.Keys, monitored);

            Commit(tree, verified, answer.Head);
            SetContact(request.Label, state);
            return state.Map.Count > 0;
        }

        /// <summary>Creates a request with which a user becomes the owner of a label.</summary>
        /// <param name="label">The label.</param>
        /// <param name="start">
        /// One of the <see cref="DistinguishedPositions"/>. The user does not learn what has happened to the label before, and also not which value it has: compare that with a search. Use
        /// <c>null</c> for a new label: the user is then the owner since the beginning of the log.
        /// </param>
        public CryptoResult<TransparencyRequest> CreateOwnerInitRequest(string label, ulong? start = null)
        {
            return Run(() => _owned.ContainsKey(TransparencyRequest.CheckLabel(label))
                ? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The user owns this label already.")
                : new TransparencyRequest(TransparencyRequestType.OwnerInit, _tree?.Size, label) { Start = start });
        }

        /// <summary>Verifies the answer to a request of a new owner.</summary>
        /// <param name="request">The request from <see cref="CreateOwnerInitRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        /// <returns>The newest version that the label had at the start, or -1 when it had none. <see cref="CreateUpdateRequest"/> tells which versions exist since then.</returns>
        public CryptoResult<long> ProcessOwnerInitResponse(TransparencyRequest request, byte[] response)
        {
            return Run(() =>
            {
                OwnerInitResponse answer = Read(request, TransparencyRequestType.OwnerInit, response, reader => OwnerInitResponse.Read(reader, Configuration));
                uint[] greatest = answer.GreatestVersions;
                if (greatest.Zip(greatest.Skip(1)).Any(pair => pair.First < pair.Second))
                {
                    throw TransparencyException.Invalid("An earlier entry of the log has a newer version.");
                }

                // The number of versions is checked before their keys. Otherwise one answer could keep the client busy for many seconds.
                OwnerState state = new() { Verified = request.Start };
                CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, state.Versions);
                List<ulong> entries = request.Start is ulong start ? tree.GetOwnerEntries(start) : [];
                if (greatest.Length > entries.Count)
                {
                    throw TransparencyException.Invalid("The answer has versions for entries that it does not prove.");
                }

                uint[] ladder = [.. greatest.Distinct().SelectMany(BinaryLadder.GetVersions).Append(0u).Distinct().OrderBy(item => item)];
                if (answer.BinaryLadder.Length != ladder.Length)
                {
                    throw TransparencyException.Invalid("The answer does not have the expected versions.");
                }

                foreach ((uint version, BinaryLadderStep step) in ladder.Zip(answer.BinaryLadder))
                {
                    state.Learn(version, GetVersionData(request.Label, version, step));
                }

                for (int i = 0; i < entries.Count; i++)
                {
                    tree.VerifyGreatest(entries[i], i < greatest.Length ? greatest[i] : null);
                }

                VerifiedTree verified = Finish(tree, answer.Head);
                state.Prove(verified.ProvenVersions);
                if (greatest.Length > 0)
                {
                    state.History.Add((request.Start!.Value, greatest[0]));
                }

                Commit(tree, verified, answer.Head);
                state.Prune();
                _owned[request.Label] = state;
                return greatest.Length > 0 ? greatest[0] : -1L;
            });
        }

        /// <summary>
        /// Creates a request that changes the value of an own label, or that asks for changes of others.
        /// </summary>
        /// <param name="label">The label.</param>
        /// <param name="values">The new values, usually one. Without any, the log tells the versions that the client does not know, and refuses the request when there are none.</param>
        public CryptoResult<TransparencyRequest> CreateUpdateRequest(string label, params byte[][] values)
        {
            return Run(() => Operation.Required(values).Length > byte.MaxValue || Array.Exists(values, value => value == null)
                ? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The values are invalid.")
                : new TransparencyRequest(TransparencyRequestType.Update, _tree?.Size, TransparencyRequest.CheckLabel(label))
                {
                    GreatestVersion = GetOwned(label).GreatestVersion,
                    Values = values,
                });
        }

        /// <summary>Verifies that the log has stored new versions of an own label.</summary>
        /// <param name="request">The request from <see cref="CreateUpdateRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        /// <returns>
        /// The new versions, or an error. After an error with <see cref="CryptoErrorCode.AuthenticationFailed"/> the client forgets versions that the log has reported, but never proven. Ask for
        /// them again with <see cref="CreateUpdateRequest"/>.
        /// </returns>
        public CryptoResult<TransparencyUpdateResult> ProcessUpdateResponse(TransparencyRequest request, byte[] response)
        {
            return RunForOwner(request, () =>
            {
                UpdateResponse answer = Read(request, TransparencyRequestType.Update, response, reader => UpdateResponse.Read(reader, Configuration));
                string label = request.Label;
                OwnerState before = GetOwned(label);
                OwnerState state = before.Clone();
                uint? previous = state.GreatestVersion;
                if (previous != request.GreatestVersion)
                {
                    throw OutdatedRequest();
                }

                if (answer.Position <= state.Verified || (state.History.Count > 0 && answer.Position <= state.History[^1].Position))
                {
                    throw TransparencyException.Invalid("The log claims that a new version is older than the versions that the owner has checked.");
                }

                // With a service operator, an entry can also consist of skipped versions alone. The values then follow in a later entry.
                bool isSkipped = answer.Values.Length == 0 && answer.Info.Length == 0 && answer.SkippedVersions > 0;
                bool isOwnUpdate = answer.Values.Length == 0 && !isSkipped;
                byte[][] values = isOwnUpdate ? request.Values : answer.Values;
                ulong first = previous + 1UL ?? 0;
                ulong count = (ulong)answer.SkippedVersions + (ulong)values.Length;
                if (count == 0 || answer.Info.Length != values.Length || count > byte.MaxValue || first + count - 1 > uint.MaxValue)
                {
                    throw TransparencyException.Invalid("The answer does not have the expected versions.");
                }

                uint greatest = (uint)(first + count - 1);
                List<TransparencyVersion> versions = [];
                Dictionary<uint, byte[]> commitments = [];
                for (uint i = 0; i < count; i++)
                {
                    uint version = (uint)first + i;
                    if (i < answer.SkippedVersions)
                    {
                        commitments.Add(version, new byte[SuiteAlgorithms.HashSize]);
                        continue;
                    }

                    (byte[] opening, byte[] signature) = answer.Info[i - answer.SkippedVersions];
                    LabelValue value = new(values[i - answer.SkippedVersions], signature);
                    value.Verify(Configuration, label, version);
                    commitments.Add(version, value.Commit(Configuration, opening, label, version));
                    versions.Add(new TransparencyVersion(version, value.Value));
                }

                uint[] ladder = GetUpdateLadder(previous, (uint)first, greatest);
                if (answer.BinaryLadder.Length != ladder.Length)
                {
                    throw TransparencyException.Invalid("The answer does not have the expected versions.");
                }

                foreach ((uint version, BinaryLadderStep step) in ladder.Zip(answer.BinaryLadder))
                {
                    if (step.Commitment != null && (previous == null || version > previous))
                    {
                        throw TransparencyException.Invalid("The answer has an unexpected commitment.");
                    }

                    state.Learn(version, GetVersionData(label, version, step));
                }

                // The keys of some new versions are known since the previous version, because its proofs show that they did not exist.
                foreach ((uint version, byte[] commitment) in commitments.Where(item => state.Versions.ContainsKey(item.Key)))
                {
                    state.Learn(version, state.Versions[version] with { Commitment = commitment });
                }

                CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, state.Versions);
                if (answer.Position >= tree.Size)
                {
                    throw TransparencyException.Invalid("The position does not exist.");
                }

                tree.VerifyUpdate(answer.Position, previous, previous == null ? null : state.History[^1].Position, (uint)count, state.GetGreatestVersion);
                bool isDistinguished = tree.IsDistinguished(answer.Position);

                // The proof leaves out the distinguished entries, because the owner checks them anyway. Without them, the version could be older than the log says.
                ulong? required = isDistinguished ? answer.Position
                    : answer.Position > 0 && tree.IsDistinguished(answer.Position - 1) && !(answer.Position - 1 <= state.Verified) ? answer.Position - 1 : null;
                VerifiedTree verified = Finish(tree, answer.Head);

                state.Prove(verified.ProvenVersions);
                state.History.Add((answer.Position, greatest));
                if (!isDistinguished)
                {
                    state.Watch(answer.Position, greatest);
                }

                state.BeforeUnproven ??= before;
                state.UnprovenPosition ??= answer.Position;
                state.RequiredEntry = required ?? state.RequiredEntry;
                state.DropProven();
                Commit(tree, verified, answer.Head);
                state.Prune();
                _owned[label] = state;

                // When the answer to an earlier attempt got lost, the log already has the versions.
                isOwnUpdate |= versions.Count > 0 && versions.Select(version => version.Value).SequenceEqual(request.Values, ByteArrayComparer.Instance);
                return new TransparencyUpdateResult(isOwnUpdate, required == null, versions);
            });
        }

        /// <summary>Creates a request that checks whether the log contains an own label correctly.</summary>
        /// <param name="label">One of the <see cref="OwnedLabels"/>.</param>
        public CryptoResult<TransparencyRequest> CreateOwnerMonitorRequest(string label)
        {
            return Run(() =>
            {
                OwnerState state = GetOwned(TransparencyRequest.CheckLabel(label));
                return new TransparencyRequest(TransparencyRequestType.OwnerMonitor, _tree?.Size, label)
                {
                    Entries = ToEntries(state),
                    Start = state.Verified,
                    GreatestVersion = state.GreatestVersion,
                };
            });
        }

        /// <summary>Verifies the answer to a request that monitors an own label.</summary>
        /// <param name="request">The request from <see cref="CreateOwnerMonitorRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        /// <returns>
        /// Whether the whole log is checked. Otherwise call <see cref="CreateUpdateRequest"/> without values to learn about new versions, and then monitor the label again. When this makes no
        /// progress, the log hides something. After an error with <see cref="CryptoErrorCode.AuthenticationFailed"/>, tell the user. The client then forgets versions that the log has reported, but
        /// never proven. Ask for them again with <see cref="CreateUpdateRequest"/>. When the log refuses to answer, call <see cref="ForgetUnprovenVersions"/>. When the errors do not end,
        /// <see cref="RemoveOwnedLabel"/> and a new <see cref="CreateOwnerInitRequest"/> start again as a last resort.
        /// </returns>
        public CryptoResult<bool> ProcessOwnerMonitorResponse(TransparencyRequest request, byte[] response)
        {
            return RunForOwner(request, () =>
            {
                ProofResponse answer = Read(request, TransparencyRequestType.OwnerMonitor, response, reader => ProofResponse.Read(reader, Configuration));
                OwnerState state = GetOwned(request.Label).Clone();
                if (!ToEntries(state).SequenceEqual(request.Entries) || state.Verified != request.Start || state.GreatestVersion != request.GreatestVersion)
                {
                    throw OutdatedRequest();
                }

                CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, state.Versions);
                Dictionary<ulong, uint> map = GetRequested(request, state);
                List<MonitoredVersion> monitored = tree.Monitor(map, isOwner: true, state.Verified);
                ulong? verifiedEntry = state.Verified;
                bool isWholeMap = request.Entries.Length == 0 || !state.ProvenMap.Any(entry => entry.Key > request.Entries[^1].Position);
                bool isComplete = tree.MonitorOwned(state.Verified, state.GetGreatestVersion, _ => tree.HasNoMoreProofs, entry => verifiedEntry = entry);
                VerifiedTree verified = Finish(tree, answer.Head);

                state.Prove(verified.ProvenVersions);
                if (verifiedEntry is ulong position && verifiedEntry != state.Verified)
                {
                    state.Verify(position);
                }

                state.Replace(map.Keys, monitored.Where(item => item.Skipped == null || item.Skipped > state.Verified || state.Verified == null));
                state.DropProven();
                Commit(tree, verified, answer.Head);
                state.Prune();
                _owned[request.Label] = state;
                return isComplete && isWholeMap;
            });
        }

        /// <summary>
        /// Forgets versions of an own label that the log has reported, but not proven yet. Call this when the log does not answer a request of the owner: when somebody on the way has invented a version,
        /// the log refuses every request that mentions it, and cannot prove the mistake. This loses nothing, because <see cref="CreateUpdateRequest"/> gets everything again that is true.
        /// </summary>
        /// <param name="label">The label.</param>
        /// <returns>Whether there was something to forget.</returns>
        public bool ForgetUnprovenVersions(string label)
        {
            return Locked(() =>
            {
                if (!_owned.TryGetValue(label, out OwnerState? state) || state.BeforeUnproven == null)
                {
                    return false;
                }

                _owned[label] = state.BeforeUnproven;
                return true;
            });
        }

        /// <summary>Forgets that the user owns a label, for example when the account was deleted.</summary>
        /// <param name="label">The label.</param>
        /// <returns>Whether the user has owned the label.</returns>
        public bool RemoveOwnedLabel(string label)
        {
            return Locked(() => _owned.Remove(label));
        }

        /// <summary>Creates a request for the recent distinguished entries of the log, which are the same for all users.</summary>
        public CryptoResult<TransparencyRequest> CreateDistinguishedRequest()
        {
            return Run(() => new TransparencyRequest(TransparencyRequestType.Distinguished, _tree?.Size) { Start = _distinguished.Count == 0 ? null : _distinguished[^1].Size - 1 });
        }

        /// <summary>Verifies the recent distinguished entries of the log.</summary>
        /// <param name="request">The request from <see cref="CreateDistinguishedRequest"/>.</param>
        /// <param name="response">The answer of the log.</param>
        /// <returns>The number of new entries.</returns>
        public CryptoResult<int> ProcessDistinguishedResponse(TransparencyRequest request, byte[] response)
        {
            return Run(() =>
            {
                ProofResponse answer = Read(request, TransparencyRequestType.Distinguished, response, reader => ProofResponse.Read(reader, Configuration));
                CombinedTreeVerifier tree = Begin(answer.Head, answer.Proof, NoVersions);
                List<ulong> entries = tree.GetRecentDistinguished(request.Start, RecentEntries);
                VerifiedTree verified = Finish(tree, answer.Head);
                entries.Reverse();
                List<RetainedTree> distinguished =
                [
                    .. _distinguished.Where(item => item.Size - 1 <= request.Start && !IsExpired(item, tree.LastTimestamp)),
                    .. entries.Select(entry => verified.Retain(entry + 1)),
                ];
                Commit(tree, verified, answer.Head);
                _distinguished = [.. distinguished.Skip(distinguished.Count - RecentEntries)];
                _pending.RemoveAll(item => FindConfirmed(item) != null && !IsContradicted(item));
                return entries.Count;
            });
        }

        /// <summary>
        /// Verifies a credential that another user has sent, for example together with the first message. This needs no request to the log, which therefore does not learn who talks to whom.
        /// </summary>
        /// <param name="credential">The data from <see cref="TransparencyLog.CreateCredential"/>.</param>
        /// <param name="label">
        /// The label that the sender should have, or <c>null</c> when this is not known yet. Everybody can send a valid credential for the own label, and also pass on one of somebody else. With
        /// another label, the client returns <see cref="CryptoErrorCode.InvalidArgument"/>, and remembers nothing.
        /// </param>
        /// <returns>
        /// The proven value. An error with <see cref="CryptoErrorCode.General"/> means that the client does not know the entry that the credential refers to, that one of the clocks is wrong, or
        /// that there are too many <see cref="PendingCredentials"/>. Do not ask the log immediately in this case, because it could then guess the sender: wait for the next regular
        /// <see cref="CreateDistinguishedRequest"/>.
        /// </returns>
        public CryptoResult<TransparencyCredential> VerifyCredential(byte[] credential, string? label = null)
        {
            return Run(() =>
            {
                WireReader reader = new(Operation.Required(credential));
                Credential content = Credential.Read(reader, Configuration);
                reader.End();
                if (label != null && content.Label != label)
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The credential belongs to another label.");
                }

                ulong now = (ulong)Math.Max(0, _clock().ToUnixTimeMilliseconds());
                RetainedTree known = _distinguished.Find(tree => tree.Size - 1 == content.Position && !IsExpired(tree, now))
                    ?? throw new TransparencyException(CryptoErrorCode.General, "The credential refers to an entry of the log that the client does not know, or that is too old.");
                Dictionary<uint, VersionData> versions = ReadLadder(content.Label, content.Version, content.Opening, content.Value, content.BinaryLadder);
                if (content.Distinguished != null)
                {
                    CombinedTreeVerifier entry = new(Configuration, known.Size, known, new CombinedTreeProof([], [content.Distinguished], [], []), versions);
                    entry.VerifyGreatest(content.Position, content.Version);
                    entry.Finish(null);
                    return new TransparencyCredential(content.Label, content.Version, content.Value.Value, isConfirmed: true, known.Frontier[^1].Timestamp);
                }

                TreeHead head = content.Head!;
                if (head.Size <= known.Size || head.Size > ImplicitSearchTree.MaximumSize)
                {
                    throw TransparencyException.Invalid("The credential does not contain newer entries of the log.");
                }

                CombinedTreeVerifier tree = new(Configuration, head.Size, known, content.Search!, versions);
                tree.UpdateView();
                ulong terminal = tree.SearchGreatest(content.Version);
                if (terminal <= content.Position)
                {
                    throw TransparencyException.Invalid("The entry that all users know has the version already, and the credential does not say so.");
                }

                VerifiedTree verified = tree.Finish(null);
                if (!Configuration.Algorithms.Signature.Verify(
                    Configuration.SignaturePublicKey, TreeHead.GetSignedData(Configuration, tree.Size, verified.GetRoot(tree.Size)), head.Signature))
                {
                    throw TransparencyException.Invalid("The signature of the log is invalid.");
                }

                if (tree.LastTimestamp > (decimal)now + TransparencyConfiguration.ToMilliseconds(Configuration.MaximumAhead))
                {
                    throw new TransparencyException(CryptoErrorCode.General, "The credential contains an entry from the future. Either the log is wrong, or the clock of the user.");
                }

                LabelState state = new();
                foreach ((uint version, VersionData data) in versions.Where(item => item.Key <= content.Version))
                {
                    state.Learn(version, data);
                }

                PendingCredential pending = new(
                    [.. credential], content.Label, content.Version, terminal, verified.Entries[terminal].PrefixRoot, verified.Retain(tree.Size), state);
                if (IsContradicted(pending))
                {
                    throw Contradicted();
                }

                if (_pending.Exists(item => Contradict(item, pending) || Contradict(pending, item)))
                {
                    throw TransparencyException.Invalid("The log has shown another version of the label in an earlier credential, or another value for the same one.");
                }

                if (FindConfirmed(pending) is { } confirming)
                {
                    return new TransparencyCredential(content.Label, content.Version, content.Value.Value, isConfirmed: true, confirming.Frontier[^1].Timestamp);
                }

                Remember(pending);
                return new TransparencyCredential(content.Label, content.Version, content.Value.Value, isConfirmed: false, tree.LastTimestamp);
            });
        }

        /// <summary>Confirms one of the <see cref="PendingCredentials"/>.</summary>
        /// <param name="credential">The credential.</param>
        /// <param name="update">The data from <see cref="TransparencyLog.CreateCredentialUpdate"/> for the <see cref="TransparencyPendingCredential.ConfirmingPosition"/>.</param>
        /// <returns>
        /// <c>true</c>, or an error. If a credential that <see cref="TransparencyPendingCredential.NeedsConfirmation"/> cannot be confirmed in any way, tell the user: the log has probably
        /// shown a wrong value to somebody, and hides it now.
        /// </returns>
        public CryptoResult<bool> ConfirmCredential(byte[] credential, byte[] update)
        {
            return Run(() =>
            {
                PendingCredential pending = _pending.Find(item => item.Data.AsSpan().SequenceEqual(Operation.Required(credential)))
                    ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The credential is unknown, or confirmed already.");
                if (IsContradicted(pending))
                {
                    throw Contradicted();
                }

                RetainedTree known = FindConfirmation(pending)
                    ?? throw new TransparencyException(CryptoErrorCode.General, "The client does not know an entry yet that can confirm the credential. Try it again after the next request for distinguished entries.");
                WireReader reader = new(Operation.Required(update));
                CombinedTreeProof proof = CombinedTreeProof.Read(reader);
                reader.End();
                CombinedTreeVerifier tree = new(Configuration, known.Size, pending.Tree, proof, pending.State.Versions);
                tree.UpdateView();
                if (Configuration.Mode == TransparencyDeploymentMode.ContactMonitoring)
                {
                    tree.Monitor(new Dictionary<ulong, uint> { [pending.Terminal] = pending.Version }, isOwner: false, start: null);
                }

                if (!tree.Finish(null).GetRoot(known.Size).AsSpan().SequenceEqual(known.Root))
                {
                    throw TransparencyException.Invalid("The credential belongs to another history of the log than the user sees.");
                }

                _pending.Remove(pending);
                return true;
            });
        }

        /// <summary>Forgets a credential that could not be confirmed.</summary>
        /// <param name="credential">The credential.</param>
        /// <returns>Whether the client has remembered it.</returns>
        public bool RemovePendingCredential(byte[] credential)
        {
            return Locked(() => _pending.RemoveAll(item => item.Data.AsSpan().SequenceEqual(credential)) > 0);
        }

        /// <summary>
        /// Returns the roots of the log at the recent distinguished entries, which are the same for all users. When two users compare them in a way that the log cannot influence, they notice
        /// whether it shows them different histories.
        /// </summary>
        /// <returns>The <c>DistinguishedHead</c> structure of the draft. It contains nothing about the user.</returns>
        public byte[] ExportDistinguishedHead()
        {
            return Locked(() => new WireWriter().Vector(_distinguished, 1, (item, tree) => item.Raw(tree.Root)).ToArray());
        }

        /// <summary>Compares the history of the log with what another user has seen, section 10.2.</summary>
        /// <param name="other">The data from <see cref="ExportDistinguishedHead"/> of the other user.</param>
        /// <returns>
        /// The number of entries that both know. An error with <see cref="CryptoErrorCode.AuthenticationFailed"/> means that they have none in common: either one of the two has not called
        /// <see cref="CreateDistinguishedRequest"/> for a long time, or the log shows them different histories. While a log is only some days old, or doubles its size in a short time, the recent
        /// entries change fast, and some hours are a long time. An error with <see cref="CryptoErrorCode.General"/> means that one of the two does not know any entry yet.
        /// </returns>
        public CryptoResult<int> CompareDistinguishedHead(byte[] other)
        {
            return Run(() =>
            {
                WireReader reader = new(Operation.Required(other));
                byte[][] theirs = reader.Vector(1, SuiteAlgorithms.HashSize, item => item.Raw(SuiteAlgorithms.HashSize));
                reader.End();
                byte[][] own = [.. _distinguished.Select(tree => tree.Root)];
                if (own.Length == 0 || theirs.Length == 0)
                {
                    throw new TransparencyException(CryptoErrorCode.General, "One of the two users does not know an entry that can be compared yet.");
                }

                for (int shift = 1 - own.Length; shift < theirs.Length; shift++)
                {
                    int start = Math.Max(0, -shift);
                    int count = Math.Min(own.Length, theirs.Length - shift) - start;
                    if (count > 0 && Enumerable.Range(start, count).All(index => own[index].AsSpan().SequenceEqual(theirs[index + shift])))
                    {
                        return count;
                    }
                }

                throw TransparencyException.Invalid("The two users do not know a common history of the log.");
            });
        }

        /// <summary>Returns the versions whose keys the log tells the owner together with new versions, section 9.1.</summary>
        internal static uint[] GetUpdateLadder(uint? previous, uint first, uint greatest)
        {
            HashSet<uint> known = previous is uint version ? [.. BinaryLadder.GetVersions(version)] : [0];
            IEnumerable<uint> versions = BinaryLadder.GetVersions(greatest);
            if (greatest > first)
            {
                versions = versions.Concat(Enumerable.Range(0, (int)(greatest - first + 1)).Select(item => first + (uint)item));
            }

            return [.. versions.Distinct().Where(item => !known.Contains(item)).OrderBy(item => item)];
        }

        private static TransparencyException OutdatedRequest()
        {
            return new TransparencyException(CryptoErrorCode.InvalidArgument, "The client has processed another answer since it has created the request. Create a new request.");
        }

        private static TransparencyException Contradicted()
        {
            return TransparencyException.Invalid("The credential belongs to another history of the log than the user sees.");
        }

        /// <summary>
        /// Returns as much of the monitoring map as fits into one request and its answer. An answer needs at most one timestamp and one proof for each entry of the map and each entry above it, plus the
        /// path from the root to the last entry up to three times. The rest has its turn in the next requests: the answer moves the entries up in the tree, where only a few are left.
        /// </summary>
        private (ulong Position, uint Version)[] ToEntries(LabelState state)
        {
            if (_tree == null)
            {
                return [];
            }

            // The log can grow until it answers. When it does not become more than twice as large, the entries above are among these.
            ulong size = Math.Min(2 * _tree.Size, ImplicitSearchTree.MaximumSize);
            int maximum = Math.Max(40, MaximumProofSize - (3 * (BitOperations.Log2(size) + 1)));
            HashSet<ulong> nodes = [];
            List<(ulong Position, uint Version)> entries = [];
            foreach ((ulong position, uint version) in state.ProvenMap)
            {
                nodes.Add(position);
                nodes.UnionWith(ImplicitSearchTree.GetAncestors(position, size));
                if (entries.Count > 0 && nodes.Count > maximum)
                {
                    break;
                }

                entries.Add((position, version));
            }

            return [.. entries];
        }

        /// <summary>Returns the part of the monitoring map that the log has answered.</summary>
        private Dictionary<ulong, uint> GetRequested(TransparencyRequest request, LabelState state)
        {
            return ToEntries(state).SequenceEqual(request.Entries) ? request.Entries.ToDictionary(item => item.Position, item => item.Version) : throw OutdatedRequest();
        }

        private T Locked<T>(Func<T> action)
        {
            lock (_lock)
            {
                return action();
            }
        }

        private CryptoResult<T> Run<T>(Func<T> action)
        {
            return Locked(() => Operation.Run(action));
        }

        /// <summary>
        /// Runs an operation of an owner. When the log cannot prove what it has said before, the owner goes back to the last state that is proven. Otherwise one answer that somebody has changed
        /// would make all later ones invalid.
        /// </summary>
        private CryptoResult<T> RunForOwner<T>(TransparencyRequest request, Func<T> action)
        {
            return Run(() =>
            {
                try
                {
                    return action();
                }
                catch (TransparencyException ex) when (ex.Code == CryptoErrorCode.AuthenticationFailed && _owned.GetValueOrDefault(request.Label)?.BeforeUnproven is not null)
                {
                    _owned[request.Label] = _owned[request.Label].BeforeUnproven!;
                    throw TransparencyException.Invalid(ex.Message + " The log has not proven the latest versions of the label either. The client has forgotten them.");
                }
            });
        }

        private LabelState GetContact(string label)
        {
            return _contacts.TryGetValue(label, out LabelState? state) ? state : throw new TransparencyException(CryptoErrorCode.InvalidArgument, "This label does not need to be monitored.");
        }

        private OwnerState GetOwned(string label)
        {
            return _owned.TryGetValue(label, out OwnerState? state) ? state : throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The user does not own this label.");
        }

        private void SetContact(string label, LabelState state)
        {
            if (state.Map.Count == 0)
            {
                _contacts.Remove(label);
                return;
            }

            state.Prune();
            _contacts[label] = state;
        }

        private T Read<T>(TransparencyRequest request, TransparencyRequestType type, byte[] response, Func<WireReader, T> read)
        {
            if (Operation.Required(request).Type != type)
            {
                throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The request has another type.");
            }

            if (request.Last != _tree?.Size)
            {
                throw OutdatedRequest();
            }

            WireReader reader = new(Operation.Required(response));
            T answer = read(reader);
            reader.End();
            return answer;
        }

        private bool IsExpired(RetainedTree tree, ulong now)
        {
            return Configuration.Lifetime is ulong lifetime && now >= tree.Frontier[^1].Timestamp && now - tree.Frontier[^1].Timestamp >= lifetime;
        }

        /// <summary>Returns the first entry that all users know, and that is not older than the last entry of a credential.</summary>
        private RetainedTree? FindConfirmation(PendingCredential credential)
        {
            return _distinguished.Find(tree => tree.Size >= credential.Tree.Size);
        }

        /// <summary>Returns an entry that all users know, and that has the version in the credential as the newest one.</summary>
        private RetainedTree? FindConfirmed(PendingCredential credential)
        {
            return _distinguished.FindLast(tree =>
                (tree.Size - 1 == credential.Terminal && tree.Frontier[^1].PrefixRoot.AsSpan().SequenceEqual(credential.PrefixRoot)) ||
                (tree.Size == credential.Tree.Size && tree.Root.AsSpan().SequenceEqual(credential.Tree.Root)));
        }

        /// <summary>
        /// Remembers a credential until it is confirmed. For each version the oldest and the newest one are enough: otherwise somebody else could use up the space, because everybody can get any number of
        /// credentials that say the same. And without the newest one nobody would notice that the log has invented it, to hide for some time that there is a newer version.
        /// </summary>
        private void Remember(PendingCredential credential)
        {
            PendingCredential[] same = [.. _pending.Where(item => item.Label == credential.Label && item.Version == credential.Version)];
            if (same.Length == 0 && (_pending.Count >= MaximumPending ||
                _pending.Where(item => item.Label == credential.Label).Select(item => item.Version).Distinct().Count() >= MaximumPendingPerLabel))
            {
                throw new TransparencyException(CryptoErrorCode.General, "There are too many credentials that are not confirmed yet.");
            }

            if (same.Any(item => item.Data.AsSpan().SequenceEqual(credential.Data)))
            {
                return;
            }

            PendingCredential[] ordered = [.. same.Append(credential).OrderBy(item => item.Tree.Frontier[^1].Timestamp).ThenBy(item => item.Tree.Size)];
            _pending.RemoveAll(same.Contains);
            _pending.Add(ordered[0]);
            if (ordered.Length > 1)
            {
                _pending.Add(ordered[^1]);
            }
        }

        /// <summary>Tells whether the log has signed two things about a label that cannot both be true.</summary>
        private static bool Contradict(PendingCredential earlier, PendingCredential later)
        {
            return earlier.Label == later.Label && (earlier.Version == later.Version
                ? !earlier.State.Versions[earlier.Version].Commitment.AsSpan().SequenceEqual(later.State.Versions[later.Version].Commitment)
                : earlier.Version > later.Version && earlier.Tree.Size <= later.Tree.Size);
        }

        /// <summary>
        /// Tells whether a credential cannot belong to the history of the log that the user sees. Whoever invents a log can give it any size, so that the real one never has as many entries. But
        /// the times of the entries have the same order as the entries themselves. So a later entry of the real log at a position inside of the invented one shows the difference.
        /// </summary>
        private bool IsContradicted(PendingCredential credential)
        {
            RetainedTree theirs = credential.Tree;
            List<ulong> positions = ImplicitSearchTree.GetFrontier(theirs.Size);
            return (_tree == null ? _distinguished : _distinguished.Append(_tree)).Any(own =>
            {
                LogEntry last = own.Frontier[^1];
                int index = positions.IndexOf(own.Size - 1);
                return own.Size > theirs.Size ? last.Timestamp < theirs.Frontier[^1].Timestamp
                    : last.Timestamp > theirs.Frontier[^1].Timestamp || (index >= 0 && !last.GetValue().AsSpan().SequenceEqual(theirs.Frontier[index].GetValue()));
            });
        }

        /// <summary>Reads what a search result says about the versions of a label.</summary>
        private Dictionary<uint, VersionData> ReadLadder(string label, uint version, byte[] opening, LabelValue value, BinaryLadderStep[] steps)
        {
            value.Verify(Configuration, label, version);
            List<uint> ladder = BinaryLadder.GetVersions(version);
            if (steps.Length != ladder.Count)
            {
                throw TransparencyException.Invalid("The answer does not have the expected versions.");
            }

            Dictionary<uint, VersionData> versions = [];
            foreach ((uint item, BinaryLadderStep step) in ladder.Zip(steps))
            {
                if (item == version && step.Commitment != null)
                {
                    throw TransparencyException.Invalid("The answer has an unexpected commitment.");
                }

                versions.Add(item, GetVersionData(label, item, step, item == version ? value.Commit(Configuration, opening, label, version) : null));
            }

            return versions;
        }

        /// <summary>Verifies the key of a version, which the log has computed.</summary>
        private VersionData GetVersionData(string label, uint version, BinaryLadderStep step, byte[]? commitment = null)
        {
            return new VersionData(
                Configuration.Algorithms.VerifyOutput(Configuration.VrfPublicKey, LabelValue.GetVrfInput(label, version), step.Proof), commitment ?? step.Commitment);
        }

        /// <summary>Sections 4.2 and 11.4, except for the signatures</summary>
        private CombinedTreeVerifier Begin(FullTreeHead head, CombinedTreeProof proof, IReadOnlyDictionary<uint, VersionData> versions)
        {
            ulong size = head.Head?.Size ?? _tree?.Size ?? throw TransparencyException.Malformed("The answer has no tree head.");
            if (size is 0 or > ImplicitSearchTree.MaximumSize)
            {
                throw TransparencyException.Malformed("The size of the log is invalid.");
            }

            if (head.Head != null && size <= _tree?.Size)
            {
                throw TransparencyException.Invalid("The log has become smaller.");
            }

            CombinedTreeVerifier tree = new(Configuration, size, _tree, proof, versions);
            tree.UpdateView();
            decimal now = _clock().ToUnixTimeMilliseconds();
            if (tree.LastTimestamp > now + TransparencyConfiguration.ToMilliseconds(Configuration.MaximumAhead) ||
                tree.LastTimestamp < now - TransparencyConfiguration.ToMilliseconds(Configuration.MaximumBehind))
            {
                throw new TransparencyException(CryptoErrorCode.General, "The newest entry of the log is too old or in the future. Either the log hides new entries, or one of the clocks is wrong.");
            }

            return tree;
        }

        private VerifiedTree Finish(CombinedTreeVerifier tree, FullTreeHead head)
        {
            AuditorTreeHead? auditor = head.AuditorHead;
            if (auditor != null)
            {
                // Section 11.3
                if (_auditorHead != null && _auditorHead.Size < Configuration.AuditorStartPosition)
                {
                    throw TransparencyException.Invalid("The auditor has started after the entries that the user knows.");
                }

                if (auditor.Size == 0 || auditor.Size > tree.Size || auditor.Timestamp > tree.LastTimestamp)
                {
                    throw TransparencyException.Invalid("The auditor has signed something else than the log.");
                }

                if (tree.LastTimestamp - auditor.Timestamp > TransparencyConfiguration.ToMilliseconds(Configuration.MaximumAuditorLag))
                {
                    throw new TransparencyException(CryptoErrorCode.General, "The auditor has not checked the log recently. Try it again later.");
                }
            }

            VerifiedTree verified = tree.Finish(auditor?.Size);
            LogSignature signature = Configuration.Algorithms.Signature;
            if (head.Head != null &&
                !signature.Verify(Configuration.SignaturePublicKey, TreeHead.GetSignedData(Configuration, tree.Size, verified.GetRoot(tree.Size)), head.Head.Signature))
            {
                throw TransparencyException.Invalid("The signature of the log is invalid.");
            }

            if (auditor != null && !signature.Verify(
                Configuration.AuditorPublicKey, AuditorTreeHead.GetSignedData(Configuration, auditor.Timestamp, auditor.Size, verified.GetRoot(auditor.Size)), auditor.Signature))
            {
                throw TransparencyException.Invalid("The signature of the auditor is invalid.");
            }

            return verified;
        }

        /// <summary>Accepts the new state of the log. This must not happen before everything is verified.</summary>
        private void Commit(CombinedTreeVerifier tree, VerifiedTree verified, FullTreeHead head)
        {
            if (head.Head != null)
            {
                _tree = verified.Retain(tree.Size);
                _head = head.Head;
                _auditorHead = head.AuditorHead ?? _auditorHead;
            }
        }

        private void Read(WireReader reader)
        {
            if (reader.Byte() != StateVersion || !reader.Raw(SuiteAlgorithms.HashSize).AsSpan().SequenceEqual(SuiteAlgorithms.Hash(Configuration.Encoded)))
            {
                throw TransparencyException.Malformed("The state belongs to another log, or to another version of this package.");
            }

            if (reader.Byte() != 0)
            {
                _tree = RetainedTree.Read(reader);
                _head = TreeHead.Read(reader);
            }

            _auditorHead = reader.Byte() != 0 ? AuditorTreeHead.Read(reader) : null;
            _distinguished = [.. reader.Vector(1, 48, RetainedTree.Read)];
            _pending = [.. reader.Vector(4, 60, PendingCredential.Read)];
            foreach ((string label, LabelState state) in reader.Vector(4, 9, item => (TransparencyRequest.ReadLabel(item), LabelState.Read(item))))
            {
                _contacts[label] = state;
            }

            foreach ((string label, OwnerState state) in reader.Vector(4, 14, item => (TransparencyRequest.ReadLabel(item), OwnerState.Read(item))))
            {
                _owned[label] = state;
            }
        }
    }
}
