// <copyright file="TransparencyAuditor.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// Checks every change of a log for its users, see <see cref="TransparencyDeploymentMode.ThirdPartyAuditing"/>. This only helps when somebody else than the operator of the log runs it.
    /// </summary>
    /// <remarks>
    /// The auditor sees neither labels nor values. It guarantees that the log only adds versions, and that owners could see a version before it disappears. Store <see cref="Export"/>
    /// before sending a signature. All members are thread-safe.
    /// </remarks>
    public sealed class TransparencyAuditor
    {
        private const byte StateVersion = 1;
        private static readonly CombinedTreeProof NoProof = new([], [], [], []);

        private readonly object _lock = new();
        private readonly byte[] _privateKey;
        private readonly Func<DateTimeOffset> _clock;

        // The leaves that are newer than the rightmost distinguished entry, with the entry that has added them.
        private Dictionary<string, ulong> _recent = [];
        private RetainedTree? _tree;

        /// <summary>Initializes a new instance of the <see cref="TransparencyAuditor"/> class that has not seen any entry.</summary>
        /// <param name="configuration">The configuration of the log, which contains the public key of the auditor.</param>
        /// <param name="privateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public TransparencyAuditor(TransparencyConfiguration configuration, byte[] privateKey, Func<DateTimeOffset>? clock = null)
        {
            ArgumentNullException.ThrowIfNull(configuration);
            ArgumentNullException.ThrowIfNull(privateKey);
            Configuration = configuration;
            _privateKey = [.. privateKey];
            _clock = clock ?? (() => DateTimeOffset.UtcNow);
        }

        /// <summary>Gets the configuration of the log.</summary>
        public TransparencyConfiguration Configuration { get; }

        /// <summary>Gets the number of entries that the auditor has checked. This is the position of the next one.</summary>
        public ulong Size
        {
            get
            {
                lock (_lock)
                {
                    return _tree?.Size ?? 0;
                }
            }
        }

        /// <summary>Generates the keys of an auditor. The log needs the public key when it is created.</summary>
        /// <param name="suite">The algorithms of the log.</param>
        public static CryptoResult<AsymmetricKeyPair> GenerateKeyPair(TransparencyCipherSuite suite)
        {
            return Operation.Run(() => SuiteAlgorithms.GenerateSignatureKeyPair(suite));
        }

        /// <summary>Restores an auditor.</summary>
        /// <param name="configuration">The configuration of the log.</param>
        /// <param name="privateKey">The private key.</param>
        /// <param name="state">The data from <see cref="Export"/>.</param>
        /// <param name="clock">Returns the current time, or <c>null</c> for the clock of the computer.</param>
        public static CryptoResult<TransparencyAuditor> Import(TransparencyConfiguration configuration, byte[] privateKey, byte[] state, Func<DateTimeOffset>? clock = null)
        {
            return Operation.Run(() =>
            {
                TransparencyAuditor auditor = new(Operation.Required(configuration), Operation.Required(privateKey), clock);
                WireReader reader = new(Operation.Required(state));
                if (reader.Byte() != StateVersion || !reader.Raw(SuiteAlgorithms.HashSize).AsSpan().SequenceEqual(SuiteAlgorithms.Hash(configuration.Encoded)))
                {
                    throw TransparencyException.Malformed("The state belongs to another log, or to another version of this package.");
                }

                auditor._tree = reader.Byte() != 0 ? RetainedTree.Read(reader) : null;
                foreach ((byte[] key, ulong position) in reader.Vector(4, 40, item => (item.Raw(SuiteAlgorithms.HashSize), item.UInt64())))
                {
                    auditor._recent[Convert.ToHexString(key)] = position;
                }

                reader.End();
                return auditor;
            });
        }

        /// <summary>Returns what the auditor remembers, without the private key.</summary>
        public byte[] Export()
        {
            lock (_lock)
            {
                WireWriter writer = new WireWriter().Byte(StateVersion).Raw(SuiteAlgorithms.Hash(Configuration.Encoded)).Byte(_tree == null ? (byte)0 : (byte)1);
                _tree?.Write(writer);
                return writer
                    .Vector([.. _recent.OrderBy(item => item.Key, StringComparer.Ordinal)], 4, (item, leaf) => item.Raw(Convert.FromHexString(leaf.Key)).UInt64(leaf.Value))
                    .ToArray();
            }
        }

        /// <summary>Checks the next entry of the log.</summary>
        /// <param name="update">The data from <see cref="TransparencyLog.ExportAuditorUpdate"/> for the entry with the number <see cref="Size"/>.</param>
        /// <returns>
        /// The new <see cref="Size"/>. After an error the auditor must not sign anything that contains the entry, and should tell the public about it. An error with
        /// <see cref="CryptoErrorCode.General"/> means that the entry is from the future, which can also come from a wrong clock.
        /// </returns>
        public CryptoResult<ulong> Process(byte[] update)
        {
            lock (_lock)
            {
                return Operation.Run(() =>
                {
                    WireReader reader = new(Operation.Required(update));
                    AuditorUpdate entry = AuditorUpdate.Read(reader);
                    reader.End();
                    Process(entry);
                    return _tree!.Size;
                });
            }
        }

        /// <summary>Signs the log with all entries that the auditor has checked. The log passes the signature on to its users.</summary>
        /// <returns>The <c>AuditorTreeHead</c> structure of the draft.</returns>
        public CryptoResult<byte[]> SignTreeHead()
        {
            lock (_lock)
            {
                return Operation.Run(() =>
                {
                    RetainedTree tree = _tree ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The auditor has not checked any entry.");
                    ulong timestamp = tree.Frontier[^1].Timestamp;
                    byte[] signature = Configuration.Algorithms.Signature.Sign(_privateKey, AuditorTreeHead.GetSignedData(Configuration, timestamp, tree.Size, tree.Root));
                    return WireWriter.Write(new AuditorTreeHead(timestamp, tree.Size, signature).Write);
                });
            }
        }

        private static HashSet<string> GetKeys(PrefixLeaf[] leaves)
        {
            List<string> keys = [.. leaves.Select(GetKey)];
            return keys.Zip(keys.Skip(1)).All(pair => string.CompareOrdinal(pair.First, pair.Second) < 0)
                ? [.. keys]
                : throw TransparencyException.Invalid("The changes of an entry are not in order.");
        }

        private static string GetKey(PrefixLeaf leaf)
        {
            return Convert.ToHexString(leaf.VrfOutput);
        }

        private void Process(AuditorUpdate update)
        {
            if (update.Timestamp < _tree?.Frontier[^1].Timestamp)
            {
                throw TransparencyException.Invalid("The timestamps of the log are not in order.");
            }

            // Such an entry would stay the newest one until then, and users could not use the log any more.
            if (update.Timestamp > (decimal)_clock().ToUnixTimeMilliseconds() + TransparencyConfiguration.ToMilliseconds(Configuration.MaximumAhead))
            {
                throw new TransparencyException(CryptoErrorCode.General, "The entry is from the future. Either the log is wrong, or the clock of the auditor.");
            }

            HashSet<string> added = GetKeys(update.Added);
            HashSet<string> removed = GetKeys(update.Removed);
            HashSet<string> moved = GetKeys(update.Moved);
            if (moved.Overlaps(added) || moved.Overlaps(removed))
            {
                throw TransparencyException.Invalid("An entry changes a leaf and moves it as well.");
            }

            // What does not exist cannot be removed, and what exists can only be replaced openly.
            PrefixLeaf[] leaves = [.. update.Added, .. update.Removed, .. update.Moved];
            Dictionary<string, byte[]> existing = update.Removed.Concat(update.Moved).ToDictionary(GetKey, leaf => leaf.Commitment);
            byte[]?[] commitments = [.. leaves.Select(leaf => existing.GetValueOrDefault(GetKey(leaf)))];
            if (update.Proof.Results.Length != leaves.Length ||
                update.Proof.Results.Zip(commitments).Any(pair => (pair.First.Type == PrefixSearchResultType.Inclusion) != (pair.Second != null)))
            {
                throw TransparencyException.Invalid("The proof does not fit the changes of an entry.");
            }

            PrefixNode? prefixTree = PrefixTree.Restore(update.Proof, [.. leaves.Select(leaf => leaf.VrfOutput)], commitments);
            if (!PrefixTree.GetValue(prefixTree).AsSpan().SequenceEqual(_tree?.Frontier[^1].PrefixRoot ?? PrefixTree.GetValue(null)))
            {
                throw TransparencyException.Invalid("An entry does not continue the previous one.");
            }

            ulong? distinguished = GetRightmostDistinguished(update.Timestamp);
            foreach (PrefixLeaf leaf in update.Removed)
            {
                if (distinguished == null || _recent.GetValueOrDefault(GetKey(leaf)) > distinguished)
                {
                    throw TransparencyException.Invalid("The log removes a version that its owner could not see.");
                }

                prefixTree = PrefixTree.Remove(prefixTree, leaf.VrfOutput);
            }

            foreach (PrefixLeaf leaf in update.Added)
            {
                prefixTree = PrefixTree.Insert(prefixTree, leaf);
            }

            ulong position = _tree?.Size ?? 0;
            _tree = RetainedTree.Append(_tree, new LogEntry(update.Timestamp, PrefixTree.GetValue(prefixTree)));
            _recent = _recent.Where(item => distinguished == null || item.Value > distinguished).ToDictionary(item => item.Key, item => item.Value);
            foreach (string key in added)
            {
                _recent[key] = position;
            }
        }

        /// <summary>
        /// Returns the rightmost entry that is distinguished as soon as there is another entry, without this one. It is on the frontier, and its interval ends with the new entry.
        /// </summary>
        private ulong? GetRightmostDistinguished(ulong timestamp)
        {
            ulong? result = null;
            ulong left = 0;
            if (_tree != null)
            {
                foreach ((ulong position, LogEntry entry) in ImplicitSearchTree.GetFrontier(_tree.Size).Zip(_tree.Frontier))
                {
                    if (timestamp - left < Configuration.Window)
                    {
                        break;
                    }

                    result = position;
                    left = entry.Timestamp;
                }
            }

            return result;
        }
    }
}
