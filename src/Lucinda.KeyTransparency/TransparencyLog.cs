// <copyright file="TransparencyLog.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using System.Security.Cryptography;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// A transparency log for a server. It keeps everything in memory, and is meant for tests and small services.
    /// </summary>
    /// <remarks>
    /// The server must never forget an entry that a user has seen: users would take the log for dishonest. Therefore store new entries (see <see cref="Size"/> and
    /// <see cref="ExportEntry"/>) before sending an answer. All members are thread-safe.
    /// </remarks>
    public sealed class TransparencyLog
    {
        /// <summary>The number of values, and of skipped versions, that one entry can add to a label. The draft cannot prove more than 255 versions at once.</summary>
        private const int MaximumValues = 100;

        /// <summary>The number of versions without a value that one request can add before them.</summary>
        private const int MaximumSkippedValues = 1000;

        /// <summary>The log keeps every value forever, and sends it with every search.</summary>
        private const int MaximumValueSize = 65536;

        /// <summary>The number of distinguished entries that one answer to an owner proves. Together with the monitoring map, an answer can have 255 proofs.</summary>
        private const int MaximumOwnerProofs = 30;

        private const byte StateVersion = 1;

        private readonly object _lock = new();
        private readonly byte[] _signaturePrivateKey;
        private readonly byte[] _vrfPrivateKey;
        private readonly Func<DateTimeOffset> _clock;
        private readonly LogData _log = new();
        private readonly Dictionary<string, LabelData> _labels = new(StringComparer.Ordinal);
        private readonly List<byte[]> _exportedEntries = [];
        private TreeHead? _head;
        private AuditorTreeHead? _auditorHead;

        private TransparencyLog(TransparencyConfiguration configuration, byte[] signaturePrivateKey, byte[] vrfPrivateKey, Func<DateTimeOffset>? clock)
        {
            Configuration = configuration;
            _signaturePrivateKey = signaturePrivateKey;
            _vrfPrivateKey = vrfPrivateKey;
            _clock = clock ?? (() => DateTimeOffset.UtcNow);
        }

        /// <summary>Gets the configuration for the users. Applications should contain it.</summary>
        public TransparencyConfiguration Configuration { get; }

        /// <summary>Gets the entries. Tests change them, to let the log do something else than it claims.</summary>
        internal LogData Data => _log;

        /// <summary>Gets the number of entries.</summary>
        public ulong Size
        {
            get
            {
                lock (_lock)
                {
                    return _log.Size;
                }
            }
        }

        /// <summary>Creates a log with new keys, and its first entry.</summary>
        /// <param name="options">The parameters, or <c>null</c> for the default ones.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public static CryptoResult<TransparencyLog> Create(TransparencyLogOptions? options = null, Func<DateTimeOffset>? clock = null)
        {
            return Operation.Run(() =>
            {
                options ??= new TransparencyLogOptions();
                SuiteAlgorithms algorithms = SuiteAlgorithms.Get(options.CipherSuite) ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The cipher suite is unknown.");
                TimeSpan?[] durations = [options.MaximumAhead, options.MaximumBehind, options.ReasonableMonitoringWindow, options.MaximumLifetime, options.MaximumAuditorLag];
                if (durations.Any(duration => duration < TimeSpan.Zero || duration?.Ticks % TimeSpan.TicksPerMillisecond is not (null or 0)))
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The durations must be whole milliseconds, and not negative.");
                }

                if (options.AuditorPublicKey != null && options.ServiceOperatorPublicKey != null)
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, "A log cannot have an auditor and a service operator with an own key at the same time.");
                }

                bool isAudited = options.AuditorPublicKey != null;
                byte[] signaturePrivateKey = SuiteAlgorithms.GeneratePrivateKey(algorithms.Signature.GetPublicKey);
                byte[] vrfPrivateKey = SuiteAlgorithms.GeneratePrivateKey(algorithms.Vrf.GetPublicKey);
                TransparencyConfiguration configuration = new TransparencyConfiguration
                {
                    CipherSuite = options.CipherSuite,
                    Mode = isAudited ? TransparencyDeploymentMode.ThirdPartyAuditing
                        : options.ServiceOperatorPublicKey != null ? TransparencyDeploymentMode.ThirdPartyManagement : TransparencyDeploymentMode.ContactMonitoring,
                    SignaturePublicKey = algorithms.Signature.GetPublicKey(signaturePrivateKey),
                    VrfPublicKey = algorithms.Vrf.GetPublicKey(vrfPrivateKey),
                    LeafPublicKey = [.. options.ServiceOperatorPublicKey ?? []],
                    AuditorPublicKey = [.. options.AuditorPublicKey ?? []],
                    MaximumAuditorLag = isAudited ? options.MaximumAuditorLag : TimeSpan.Zero,
                    MaximumAhead = options.MaximumAhead,
                    MaximumBehind = options.MaximumBehind,
                    ReasonableMonitoringWindow = options.ReasonableMonitoringWindow,
                    MaximumLifetime = options.MaximumLifetime,
                }.Validate();
                TransparencyLog log = new(configuration, signaturePrivateKey, vrfPrivateKey, clock);
                log.Append([]);
                return log;
            });
        }

        /// <summary>Restores a log.</summary>
        /// <param name="keys">The data from <see cref="ExportKeys"/>.</param>
        /// <param name="entries">The data from <see cref="ExportEntry"/> of all entries, in their order.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public static CryptoResult<TransparencyLog> Import(byte[] keys, IEnumerable<byte[]> entries, Func<DateTimeOffset>? clock = null)
        {
            return Operation.Run(() =>
            {
                WireReader reader = new(Operation.Required(keys));
                if (reader.Byte() != StateVersion)
                {
                    throw TransparencyException.Malformed("The keys belong to another version of this package.");
                }

                CryptoResult<TransparencyConfiguration> configuration = TransparencyConfiguration.Import(reader.Opaque(2));
                if (configuration.IsFailure)
                {
                    throw new TransparencyException(configuration.ErrorCode, configuration.Error);
                }

                TransparencyLog log = new(configuration.Value, reader.Opaque(1), reader.Opaque(1), clock);
                reader.End();
                foreach (byte[] entry in Operation.Required(entries))
                {
                    log.ImportEntry(Operation.Required(entry));
                }

                return log._log.Size > 0 ? log : throw new TransparencyException(CryptoErrorCode.InvalidArgument, "A log has at least one entry.");
            });
        }

        /// <summary>Returns the configuration and the private keys. Everybody who knows them can pretend to be the log.</summary>
        public byte[] ExportKeys()
        {
            return new WireWriter().Byte(StateVersion).Opaque(Configuration.Encoded, 2).Opaque(_signaturePrivateKey, 1).Opaque(_vrfPrivateKey, 1).ToArray();
        }

        /// <summary>Returns an entry for the storage of the server. Entries never change. They contain labels and values, and are not meant for users.</summary>
        /// <param name="position">The number of the entry, which is less than <see cref="Size"/>.</param>
        public byte[] ExportEntry(ulong position)
        {
            lock (_lock)
            {
                return position < _log.Size ? [.. _exportedEntries[(int)position]] : throw new ArgumentOutOfRangeException(nameof(position));
            }
        }

        /// <summary>Adds an entry without changes. Users reject a log whose newest entry is older than <see cref="TransparencyConfiguration.MaximumBehind"/>.</summary>
        /// <returns>The number of entries.</returns>
        public CryptoResult<ulong> Refresh()
        {
            return Run(() => Append([]));
        }

        /// <summary>
        /// Adds new values of labels in one entry, for example to put existing accounts into a new log. Afterwards their owners learn about the versions.
        /// </summary>
        /// <param name="values">The labels and their new values. A label can occur several times.</param>
        /// <returns>The number of entries.</returns>
        public CryptoResult<ulong> Publish(IEnumerable<KeyValuePair<string, byte[]>> values)
        {
            return Run(() => Append([.. RequireOwnValues(Operation.Required(values))
                .Select(item => (Label: TransparencyRequest.CheckLabel(item.Key), Value: Operation.Required(item.Value)))
                .GroupBy(item => item.Label, item => new LabelValue(item.Value, []), StringComparer.Ordinal)
                .Select(group => new LabelChange(group.Key, 0, [.. group]))]));
        }

        /// <summary>Answers a request that everybody who may see the label can send.</summary>
        /// <param name="request">The request. The application has to decide first whether its sender may see the label.</param>
        /// <returns>The answer for the client, as the draft defines it.</returns>
        public CryptoResult<byte[]> Answer(TransparencyRequest request)
        {
            return Run(() => Operation.Required(request).RequiresOwner
                ? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "Only the owner of the label may send this request.")
                : GetAnswer(request));
        }

        /// <summary>Answers any request about a label to its owner. This can add a new version of the label.</summary>
        /// <param name="request">The request. The application must be sure that its sender is the owner of the label.</param>
        /// <returns>The answer for the client, as the draft defines it.</returns>
        public CryptoResult<byte[]> AnswerOwner(TransparencyRequest request)
        {
            return Run(() => GetAnswer(Operation.Required(request)));
        }

        /// <summary>Answers a request that a <see cref="TransparencyServiceOperator"/> has authorized.</summary>
        /// <param name="request">The data from <see cref="TransparencyServiceOperator.Authorize"/>.</param>
        /// <returns>The answer for the client, as the draft defines it.</returns>
        public CryptoResult<byte[]> AnswerAuthorized(byte[] request)
        {
            return Run(() =>
            {
                if (Configuration.Mode != TransparencyDeploymentMode.ThirdPartyManagement)
                {
                    throw InvalidRequest("This log has no separate service operator.");
                }

                WireReader reader = new(Operation.Required(request));
                ManagerUpdateRequest authorized = ManagerUpdateRequest.Read(reader, Configuration);
                reader.End();
                for (int i = 0; i < authorized.Values.Length; i++)
                {
                    authorized.Values[i].Verify(Configuration, authorized.Label, authorized.SignedVersion + (uint)i);
                }

                // When the service operator repeats an authorization, it can know versions that have never arrived here. They stay without a value.
                uint? newest = GetOrCreateLabel(authorized.Label).GreatestVersion;
                bool isLost = authorized.Values.Length > 0 && authorized.GreatestVersion == authorized.SignedVersion - 1 && !(authorized.GreatestVersion <= newest);
                TransparencyRequest update = new(TransparencyRequestType.Update, authorized.Last, authorized.Label)
                {
                    GreatestVersion = isLost ? newest : authorized.GreatestVersion,
                    Values = [.. authorized.Values.Select(value => value.Value)],
                };
                CheckSize(update);
                return WireWriter.Write(writer => AnswerUpdate(update, authorized.Values, authorized.SignedVersion).Write(writer, Configuration));
            });
        }

        /// <summary>
        /// Creates a credential with the newest version of a label. Its owner sends it to others, who then do not have to ask the log. Create a new one when the label changes, and regularly
        /// otherwise: it is only valid as long as its recipients know the entry of the log that it refers to.
        /// </summary>
        /// <param name="label">The label. The application has to decide first whether the user may see it.</param>
        /// <param name="position">
        /// A distinguished entry that all recipients know, or <c>null</c> for the newest one. With an older one, those who have not been online for some time can verify the credential as well.
        /// </param>
        /// <returns>The <c>Credential</c> structure of the draft, for <see cref="TransparencyClient.VerifyCredential"/>.</returns>
        public CryptoResult<byte[]> CreateCredential(string label, ulong? position = null)
        {
            return Run(() =>
            {
                LabelData data = GetLabel(Operation.Required(label));
                uint version = data.GreatestVersion!.Value;
                StoredVersion stored = data.Versions[(int)version];
                LabelValue value = stored.Value ?? throw InvalidRequest("The newest version of the label does not have a value yet.");
                CombinedTreeProver tree = CreateProver((ulong?)null, data);
                ulong known = position ?? tree.GetRightmostDistinguished() ?? throw InvalidRequest("The log does not have an entry yet that all users know.");
                if (known >= _log.Size || !tree.IsDistinguished(known) || tree.IsExpired(known))
                {
                    throw InvalidRequest("The position must be a distinguished entry that has not expired.");
                }

                Credential credential = new(
                    label, version, stored.Opening, value, data.GetSteps(BinaryLadder.GetVersions(version), item => item != version), known, null, null, null);
                if (stored.Position <= known)
                {
                    tree.VerifyGreatest(known, version);
                    credential = credential with { Distinguished = tree.ToProof(null).PrefixProofs[0] };
                }
                else
                {
                    tree = CreateProver(known + 1, data);
                    tree.SearchGreatest(version);
                    credential = credential with { Head = GetTreeHead(), Search = tree.ToProof(null) };
                }

                return WireWriter.Write(writer => credential.Write(writer, Configuration));
            });
        }

        /// <summary>Proves that the version of a credential is now in an entry of the log that all users know.</summary>
        /// <param name="credential">A credential from <see cref="CreateCredential"/> that is not confirmed yet.</param>
        /// <param name="position">
        /// The <see cref="TransparencyPendingCredential.ConfirmingPosition"/> of the recipient, or <c>null</c> for the first entry that can confirm the credential. Somebody who was not online for
        /// some days does not know that one any more.
        /// </param>
        /// <returns>The <c>CredentialUpdate</c> structure of the draft, or an error when there is no such entry yet, or when the credential does not need one.</returns>
        public CryptoResult<byte[]> CreateCredentialUpdate(byte[] credential, ulong? position = null)
        {
            return Run(() =>
            {
                WireReader reader = new(Operation.Required(credential));
                Credential content = Credential.Read(reader, Configuration);
                reader.End();
                LabelData data = GetLabel(content.Label);
                ulong size = content.Head?.Size ?? throw InvalidRequest("The credential is confirmed already.");
                if (size is 0 || size > _log.Size || content.Position >= size - 1 || content.Version >= data.Versions.Count || data.GetGreatestVersion(size - 1) != content.Version)
                {
                    throw InvalidRequest("The credential does not belong to this log.");
                }

                CombinedTreeProver search = CreateProver(content.Position + 1, data, size);
                ulong terminal = search.SearchGreatest(content.Version);
                CombinedTreeProver tree = CreateProver((ulong?)null, data);
                if (position == null && tree.IsDistinguished(terminal))
                {
                    throw InvalidRequest("The credential needs no confirmation, because all users know its entry.");
                }

                ulong next = position ?? ImplicitSearchTree.GetAncestors(terminal, _log.Size).Where(entry => entry > terminal && tree.IsDistinguished(entry)).Cast<ulong?>().Min()
                    ?? throw InvalidRequest("The log does not have an entry yet that can confirm the credential.");
                if (next < size - 1 || !tree.IsDistinguished(next))
                {
                    throw InvalidRequest("The position must be a distinguished entry that is not older than the credential.");
                }

                tree = CreateProver(size, data, next + 1);
                if (Configuration.Mode == TransparencyDeploymentMode.ContactMonitoring)
                {
                    tree.Monitor(new Dictionary<ulong, uint> { [terminal] = content.Version }, isOwner: false, start: null);
                }

                return WireWriter.Write(tree.ToProof(null).Write);
            });
        }

        /// <summary>Returns what a <see cref="TransparencyAuditor"/> needs to check an entry. This contains neither labels nor values.</summary>
        /// <param name="position">The number of the entry, which is less than <see cref="Size"/>.</param>
        /// <returns>The <c>AuditorUpdate</c> structure of the draft.</returns>
        public CryptoResult<byte[]> ExportAuditorUpdate(ulong position)
        {
            return Run(() =>
            {
                if (position >= _log.Size)
                {
                    throw InvalidRequest("This entry does not exist.");
                }

                // This log never removes anything.
                PrefixLeaf[] added = [.. _log.GetAddedLeaves(position).OrderBy(leaf => Convert.ToHexString(leaf.VrfOutput), StringComparer.Ordinal)];
                PrefixProof proof = PrefixTree.Prove(position == 0 ? null : _log.GetPrefixTree(position - 1), [.. added.Select(leaf => leaf.VrfOutput)]);
                return WireWriter.Write(writer => new AuditorUpdate(_log.GetEntry(position).Timestamp, added, [], [], proof).Write(writer));
            });
        }

        /// <summary>
        /// Accepts the newest signature of the auditor. Without one, a log with an auditor cannot answer requests. <see cref="Import"/> does not restore it.
        /// </summary>
        /// <param name="treeHead">The data from <see cref="TransparencyAuditor.SignTreeHead"/>.</param>
        /// <returns>The number of entries that the auditor has checked.</returns>
        public CryptoResult<ulong> SetAuditorTreeHead(byte[] treeHead)
        {
            return Run(() =>
            {
                WireReader reader = new(Operation.Required(treeHead));
                AuditorTreeHead head = AuditorTreeHead.Read(reader);
                reader.End();
                if (head.Size == 0 || head.Size > _log.Size || head.Size < _auditorHead?.Size)
                {
                    throw InvalidRequest("The signature of the auditor is not for a newer state of this log.");
                }

                byte[] root = LogTree.ComputeRoot(head.Size, _log.Tree.GetFullSubtreeValues(head.Size));
                _auditorHead = Configuration.Algorithms.Signature.Verify(
                    Configuration.AuditorPublicKey, AuditorTreeHead.GetSignedData(Configuration, head.Timestamp, head.Size, root), head.Signature)
                    ? head
                    : throw TransparencyException.Invalid("The signature of the auditor is invalid.");
                return head.Size;
            });
        }

        private static TransparencyException InvalidRequest(string message)
        {
            return new TransparencyException(CryptoErrorCode.InvalidArgument, message);
        }

        private CryptoResult<T> Run<T>(Func<T> action)
        {
            lock (_lock)
            {
                return Operation.Run(action);
            }
        }

        /// <summary>A third party that manages the log cannot create values itself.</summary>
        private T RequireOwnValues<T>(T values)
        {
            return Configuration.Mode != TransparencyDeploymentMode.ThirdPartyManagement ? values : throw InvalidRequest("New values need the authorization of the service operator.");
        }

        private void CheckSize(TransparencyRequest request)
        {
            if (request.Last is 0 || request.Last > _log.Size)
            {
                throw InvalidRequest("The user claims to have seen entries that do not exist.");
            }
        }

        private byte[] GetAnswer(TransparencyRequest request)
        {
            CheckSize(request);
            return request.Type switch
            {
                TransparencyRequestType.Search => WireWriter.Write(writer => AnswerSearch(request).Write(writer, Configuration)),
                TransparencyRequestType.Monitor => WireWriter.Write(AnswerMonitor(request).Write),
                TransparencyRequestType.OwnerInit => WireWriter.Write(AnswerOwnerInit(request).Write),
                TransparencyRequestType.OwnerMonitor => WireWriter.Write(AnswerOwnerMonitor(request).Write),
                TransparencyRequestType.Update => WireWriter.Write(writer => AnswerUpdate(
                    request, request.Values.Length == 0 ? [] : [.. RequireOwnValues(request.Values).Select(value => new LabelValue(value, []))], null).Write(writer, Configuration)),
                _ => WireWriter.Write(AnswerDistinguished(request).Write),
            };
        }

        private ProofResponse AnswerDistinguished(TransparencyRequest request)
        {
            CombinedTreeProver tree = CreateProver(request, null);
            tree.GetRecentDistinguished(request.Start, TransparencyClient.RecentEntries);
            return CreateResponse(request, tree);
        }

        private SearchResponse AnswerSearch(TransparencyRequest request)
        {
            LabelData label = GetLabel(request.Label);
            uint version = request.Version ?? label.GreatestVersion!.Value;
            StoredVersion? stored = version < label.Versions.Count ? label.Versions[(int)version] : null;
            if (stored?.Value == null)
            {
                throw InvalidRequest("This version of the label does not exist.");
            }

            CombinedTreeProver tree = CreateProver(request, label);
            _ = request.Version == null ? tree.SearchGreatest(version) : tree.SearchFixed(version);
            FullTreeHead head = GetHead(request);
            return new SearchResponse(
                head,
                request.Version == null ? version : null,
                stored.Opening,
                stored.Value,
                label.GetSteps(BinaryLadder.GetVersions(version), item => item != version),
                tree.ToProof(head.AuditorHead?.Size));
        }

        private ProofResponse AnswerMonitor(TransparencyRequest request)
        {
            CombinedTreeProver tree = CreateProver(request, GetLabel(request.Label));
            tree.Monitor(ReadMap(request), isOwner: false, start: null);
            return CreateResponse(request, tree);
        }

        private OwnerInitResponse AnswerOwnerInit(TransparencyRequest request)
        {
            LabelData label = GetOrCreateLabel(request.Label);
            CombinedTreeProver tree = CreateProver(request, label);
            List<uint> greatest = [];
            if (request.Start is ulong start)
            {
                if (start >= _log.Size)
                {
                    throw InvalidRequest("The starting position does not exist.");
                }

                foreach (ulong entry in tree.GetOwnerEntries(start))
                {
                    uint? version = label.GetGreatestVersion(entry);
                    tree.VerifyGreatest(entry, version);
                    if (version != null)
                    {
                        greatest.Add(version.Value);
                    }
                }
            }

            FullTreeHead head = GetHead(request);
            return new OwnerInitResponse(
                head,
                [.. greatest],
                label.GetSteps(greatest.SelectMany(BinaryLadder.GetVersions).Append(0u).Distinct().OrderBy(item => item), item => greatest.Count > 0 && item <= greatest[0]),
                tree.ToProof(head.AuditorHead?.Size));
        }

        private ProofResponse AnswerOwnerMonitor(TransparencyRequest request)
        {
            LabelData label = GetOrCreateLabel(request.Label);
            if (request.Start >= _log.Size || request.GreatestVersion >= label.Versions.Count ||
                (request.Start is ulong start && label.GetGreatestVersion(start) is uint known && !(request.GreatestVersion >= known)))
            {
                throw InvalidRequest("The user claims to know something that the log does not contain.");
            }

            CombinedTreeProver tree = CreateProver(request, label);
            tree.Monitor(ReadMap(request), isOwner: true, request.Start);
            int first = tree.ProofCount;
            tree.MonitorOwned(request.Start, label.GetGreatestVersion, IsStop, _ => { });
            return CreateResponse(request, tree);

            bool IsStop(ulong entry)
            {
                // Owners do not expect versions that they do not know.
                return tree.ProofCount - first >= MaximumOwnerProofs || (label.GetGreatestVersion(entry) is uint version && !(version <= request.GreatestVersion));
            }
        }

        /// <param name="request">The request.</param>
        /// <param name="newValues">The values of the request, with the signatures of the service operator if there is one.</param>
        /// <param name="signedVersion">The version that the service operator has signed the first value for. The versions before it do not get a value.</param>
        private UpdateResponse AnswerUpdate(TransparencyRequest request, LabelValue[] newValues, uint? signedVersion)
        {
            LabelData label = GetOrCreateLabel(request.Label);
            uint? previous = request.GreatestVersion;
            if (previous >= label.Versions.Count)
            {
                throw InvalidRequest("The user claims to know a version that does not exist.");
            }

            bool isNew = previous == label.GreatestVersion;
            if (isNew)
            {
                if (newValues.Length == 0)
                {
                    throw InvalidRequest("There are no new versions of the label.");
                }

                // Everything that can fail comes before the change. Otherwise the log would have stored it, and the user would think that it has not.
                if (Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing && _auditorHead == null)
                {
                    throw NotAudited();
                }

                long skipped = signedVersion is uint signed ? (long)signed - label.Versions.Count : 0;
                if (skipped < 0)
                {
                    throw InvalidRequest("The service operator has signed a version that does not fit this label.");
                }

                CheckValues(request.Values);
                for (int i = 0; skipped > MaximumValues; skipped -= MaximumValues, i++)
                {
                    if (i == MaximumSkippedValues / MaximumValues)
                    {
                        throw InvalidRequest("The log has skipped some of the lost versions. Repeat the authorization, so that it can go on.");
                    }

                    Append([new LabelChange(request.Label, MaximumValues, [])]);
                }

                Append([new LabelChange(request.Label, (int)skipped, newValues)]);
            }

            int first = previous is uint known ? (int)known + 1 : 0;
            ulong position = label.Versions[first].Position;
            StoredVersion[] versions = [.. label.Versions.Skip(first).TakeWhile(version => version.Position == position)];
            StoredVersion[] values = [.. versions.Where(version => version.Value != null)];
            CombinedTreeProver tree = CreateProver(request, label);
            tree.VerifyUpdate(position, previous, previous is uint last ? label.Versions[(int)last].Position : null, (uint)versions.Length, label.GetGreatestVersion);
            FullTreeHead head = GetHead(request);
            return new UpdateResponse(
                head,
                position,
                (uint)(versions.Length - values.Length),
                isNew ? [] : [.. values.Select(version => version.Value!.Value)],
                [.. values.Select(version => (version.Opening, version.Value!.Signature))],
                label.GetSteps(TransparencyClient.GetUpdateLadder(previous, (uint)first, (uint)(first + versions.Length - 1)), item => item < previous),
                tree.ToProof(head.AuditorHead?.Size));
        }

        private CombinedTreeProver CreateProver(TransparencyRequest request, LabelData? label)
        {
            return CreateProver(request.Last, label);
        }

        private CombinedTreeProver CreateProver(ulong? previousSize, LabelData? label, ulong? size = null)
        {
            CombinedTreeProver tree = new(
                Configuration, _log, previousSize, version => label!.GetKey(version), (entry, version) => label!.GetGreatestVersion(entry) >= version, size);
            tree.UpdateView();
            return tree;
        }

        private ProofResponse CreateResponse(TransparencyRequest request, CombinedTreeProver tree)
        {
            FullTreeHead head = GetHead(request);
            return new ProofResponse(head, tree.ToProof(head.AuditorHead?.Size));
        }

        private FullTreeHead GetHead(TransparencyRequest request)
        {
            if (request.Last == _log.Size)
            {
                return new FullTreeHead(null, null);
            }

            return new FullTreeHead(
                GetTreeHead(),
                Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing ? _auditorHead ?? throw NotAudited() : null);
        }

        private static TransparencyException NotAudited()
        {
            return InvalidRequest("The auditor has not signed the log yet.");
        }

        private TreeHead GetTreeHead()
        {
            if (_head?.Size != _log.Size)
            {
                byte[] root = LogTree.ComputeRoot(_log.Size, _log.Tree.GetFullSubtreeValues(_log.Size));
                _head = new TreeHead(_log.Size, Configuration.Algorithms.Signature.Sign(_signaturePrivateKey, TreeHead.GetSignedData(Configuration, _log.Size, root)));
            }

            return _head;
        }

        private LabelData GetLabel(string label)
        {
            return _labels.TryGetValue(label, out LabelData? data) && data.Versions.Count > 0 ? data : throw InvalidRequest("The label does not exist.");
        }

        internal LabelData GetOrCreateLabel(string label)
        {
            if (!_labels.TryGetValue(label, out LabelData? data))
            {
                data = new LabelData(Configuration, _vrfPrivateKey, label);
                _labels.Add(label, data);
            }

            return data;
        }

        /// <summary>Section 13.2</summary>
        private SortedDictionary<ulong, uint> ReadMap(TransparencyRequest request)
        {
            SortedDictionary<ulong, uint> map = [];
            LabelData label = GetOrCreateLabel(request.Label);
            ulong? previous = null;
            foreach ((ulong position, uint version) in request.Entries)
            {
                if (previous >= position || position >= _log.Size || version >= label.Versions.Count || map.ContainsValue(version))
                {
                    throw InvalidRequest("The monitoring map is invalid.");
                }

                ulong first = label.Versions[(int)version].Position;
                if (position != first && !ImplicitSearchTree.GetAncestors(first, _log.Size).Contains(position))
                {
                    throw InvalidRequest("The monitoring map is invalid.");
                }

                map.Add(position, version);
                previous = position;
            }

            return map;
        }

        /// <summary>Checks the new values for one label.</summary>
        internal static void CheckValues(IReadOnlyCollection<byte[]> values)
        {
            if (values.Count > MaximumValues)
            {
                throw InvalidRequest($"A label can get at most {MaximumValues} new versions at once.");
            }

            if (values.Any(value => value.Length > MaximumValueSize))
            {
                throw InvalidRequest($"A value can have at most {MaximumValueSize} bytes.");
            }
        }

        private ulong Append(IReadOnlyList<LabelChange> changes)
        {
            foreach (LabelChange change in changes)
            {
                CheckValues([.. change.Values.Select(value => value.Value)]);
            }

            ulong timestamp = (ulong)Math.Max(0, _clock().ToUnixTimeMilliseconds());
            if (_log.Size > 0)
            {
                ulong last = _log.GetEntry(_log.Size - 1).Timestamp;
                if (last > timestamp + TransparencyConfiguration.ToMilliseconds(Configuration.MaximumAhead))
                {
                    throw new TransparencyException(CryptoErrorCode.General, "The newest entry of the log is from the future. The clock of the server is wrong, or was wrong before.");
                }

                timestamp = Math.Max(timestamp, last);
            }

            WireWriter writer = new WireWriter().UInt64(timestamp);
            writer.Vector(changes, 4, (item, change) =>
            {
                item.Opaque(LabelValue.Encode(change.Label), 1);
                uint version = (uint)GetOrCreateLabel(change.Label).Versions.Count;
                item.Vector([.. Enumerable.Repeat<LabelValue?>(null, change.Skipped), .. change.Values], 2, (output, value) =>
                {
                    (byte[] proof, byte[] key) = Configuration.Algorithms.Evaluate(_vrfPrivateKey, LabelValue.GetVrfInput(change.Label, version++));
                    output.Raw(proof).Raw(key).Byte(value == null ? (byte)0 : (byte)1);
                    if (value != null)
                    {
                        output.Raw(RandomNumberGenerator.GetBytes(SuiteAlgorithms.OpeningSize));
                        value.Write(output, Configuration);
                    }
                });
            });
            ImportEntry(writer.ToArray());
            return _log.Size;
        }

        private void ImportEntry(byte[] data)
        {
            WireReader reader = new(data);
            ulong timestamp = reader.UInt64();
            int proofSize = Configuration.Algorithms.Vrf.ProofSize;
            (string Label, (byte[] Proof, byte[] Key, byte[] Opening, LabelValue? Value)[] Versions)[] changes = reader.Vector(4, 4, item => (TransparencyRequest.ReadLabel(item), item.Vector(
                2,
                proofSize + 33,
                input =>
                {
                    byte[] proof = input.Raw(proofSize);
                    byte[] key = input.Raw(SuiteAlgorithms.HashSize);
                    return input.Byte() == 0 ? (proof, key, [], (LabelValue?)null) : (proof, key, input.Raw(SuiteAlgorithms.OpeningSize), LabelValue.Read(input, Configuration));
                })));
            reader.End();
            if (_log.Size > 0 && timestamp < _log.GetEntry(_log.Size - 1).Timestamp)
            {
                throw TransparencyException.Malformed("The entries are not in order.");
            }

            PrefixNode? prefixTree = _log.CurrentPrefixTree;
            List<PrefixLeaf> added = [];
            foreach ((string name, (byte[] Proof, byte[] Key, byte[] Opening, LabelValue? Value)[] versions) in changes)
            {
                LabelData label = GetOrCreateLabel(name);
                foreach ((byte[] proof, byte[] key, byte[] opening, LabelValue? value) in versions)
                {
                    byte[] commitment = value?.Commit(Configuration, opening, name, (uint)label.Versions.Count) ?? new byte[SuiteAlgorithms.HashSize];
                    label.Add(new StoredVersion(_log.Size, proof, key, commitment, opening, value));
                    added.Add(new PrefixLeaf(key, commitment));
                    prefixTree = PrefixTree.Insert(prefixTree, added[^1]);
                }
            }

            _log.Append(timestamp, prefixTree, [.. added]);
            _exportedEntries.Add(data);
        }

        /// <summary>New versions of a label: first some without a value, and then those with a value.</summary>
        private sealed record LabelChange(string Label, int Skipped, IReadOnlyList<LabelValue> Values);
    }
}
