// <copyright file="DishonestLogSimulationTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>A log that signs anything. It adds wrong versions, removes them, and restores the right ones at random.</summary>
    public class DishonestLogSimulationTests
    {
        /// <summary>
        /// When Bob has finished monitoring without an error, every version that he was shown is in a distinguished entry, or a newer one. Section 8 promises that the owner can see it there.
        /// </summary>
        [Theory]
        [InlineData(1, false)]
        [InlineData(2, true)]
        public void WhatTheLogHasShown_CanBeSeenByTheOwner(int part, bool searchesOldVersions)
        {
            int accepted = 0;
            int noticed = 0;
            for (int run = 0; run < 60; run++)
            {
                Random random = new((part * 1000) + run);
                TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.FromHours(10), MaximumBehind = TimeSpan.FromHours(30) });
                DishonestLog log = new(network);
                TransparencyClient bob = network.CreateClient();
                for (int i = random.Next(8, 24); i > 0; i--)
                {
                    log.Append(1);
                }

                List<(ulong Position, uint Version, byte[] Commitment)> seen = [];
                bool isNoticed = false;
                for (int step = 0; step < 25 && !isNoticed; step++)
                {
                    switch (random.Next(8))
                    {
                        case 0:
                            log.Append(random.Next(3) == 0 ? random.Next(1, 4) : 0);
                            break;
                        case 1:
                            // A version of the owner, or a wrong one that the owner has to accept
                            log.Honest.Add(log.Current.Count > log.Honest.Count && random.Next(2) == 0 ? 1 : 0);
                            log.Current = [.. log.Honest];
                            log.Append(0);
                            break;
                        case 2:
                            // A wrong version, or a wrong value for one that exists
                            if (random.Next(3) > 0 || log.Current.Count == 0)
                            {
                                log.Current.Add(1);
                            }
                            else
                            {
                                log.Current[random.Next(log.Current.Count)] = 1;
                            }

                            log.Append(0);
                            break;
                        case 3:
                            log.Current = [.. log.Honest];
                            log.Append(0);
                            break;
                        case 4 or 5 when log.Current.Count > 0:
                            uint? version = searchesOldVersions && random.Next(2) == 0 ? (uint)random.Next(log.Current.Count) : null;
                            (TransparencyRequest request, byte[] answer, int variant) = log.Search(bob, version);
                            CryptoResult<TransparencySearchResult> result = bob.ProcessSearchResponse(request, answer);
                            if (result.IsSuccess && result.Value.RequiresMonitoring)
                            {
                                seen.Add((log.Size - 1, result.Value.Version, log.Get(result.Value.Version, variant).Commitment));
                            }

                            isNoticed = result.ErrorCode == CryptoErrorCode.AuthenticationFailed;
                            break;
                        case > 5:
                            isNoticed = MonitorFails(log, bob);
                            break;
                    }
                }

                log.Current = [.. log.Honest];
                for (int i = 0; i < 40 && !isNoticed; i++)
                {
                    log.Append(1);
                    isNoticed = i % 5 == 4 && MonitorFails(log, bob);
                }

                if (isNoticed)
                {
                    noticed++;
                    continue;
                }

                Assert.Empty(bob.MonitoredLabels);
                ulong[] distinguished = log.GetDistinguishedEntries();
                foreach ((ulong position, uint version, byte[] commitment) in seen)
                {
                    accepted++;
                    Assert.True(
                        Array.Exists(distinguished, entry => entry + 40 >= position && log.Contains(entry, version, commitment)) ||
                        Array.Exists(distinguished, entry => entry > position && log.Trees[(int)entry].Count > version + 1),
                        $"Run {run}: nobody else can see version {version} from entry {position}.");
                }
            }

            Assert.True(accepted > 10, $"Only {accepted} versions were accepted.");
            Assert.True(noticed > 10, $"Only {noticed} lies were noticed.");
        }

        private static bool MonitorFails(DishonestLog log, TransparencyClient client)
        {
            if (client.MonitoredLabels.Count == 0)
            {
                return false;
            }

            TransparencyRequest request = Value(client.CreateMonitorRequest("alice"));
            return client.ProcessMonitorResponse(request, log.Monitor(request)).ErrorCode == CryptoErrorCode.AuthenticationFailed;
        }

        /// <summary>Signs every state, whatever it contains.</summary>
        private sealed class DishonestLog(TransparencyNetwork network)
        {
            private readonly Dictionary<(uint, int), (byte[] Opening, LabelValue Value, byte[] Commitment)> _values = [];

            public List<List<int>> Trees { get; } = [[]];

            public List<int> Honest { get; } = [];

            public List<int> Current { get; set; } = [];

            public ulong Size => network.Log.Size;

            private LabelData Label => network.Log.GetOrCreateLabel("alice");

            public (byte[] Opening, LabelValue Value, byte[] Commitment) Get(uint version, int variant)
            {
                if (!_values.TryGetValue((version, variant), out (byte[] Opening, LabelValue Value, byte[] Commitment) result))
                {
                    byte[] opening = new byte[16];
                    LabelValue value = new(Bytes($"v{version}.{variant}"), []);
                    result = (opening, value, value.Commit(network.Log.Configuration, opening, "alice", version));
                    _values.Add((version, variant), result);
                }

                return result;
            }

            public void Append(int hours)
            {
                network.Now += TimeSpan.FromMinutes((hours * 60) + 1);
                PrefixNode? tree = null;
                for (int version = 0; version < Current.Count; version++)
                {
                    tree = PrefixTree.Insert(tree, new PrefixLeaf(Label.GetKey((uint)version), Get((uint)version, Current[version]).Commitment));
                }

                network.Log.Data.Append((ulong)network.Now.ToUnixTimeMilliseconds(), tree);
                Trees.Add([.. Current]);
            }

            public bool Contains(ulong entry, uint version, byte[] commitment)
            {
                return Trees[(int)entry].Count > version && Get(version, Trees[(int)entry][(int)version]).Commitment.SequenceEqual(commitment);
            }

            public ulong[] GetDistinguishedEntries()
            {
                Prover tree = new(network.Log.Configuration, network.Log.Data, null, Label.GetKey, (_, _) => false);
                return [.. Enumerable.Range(0, (int)Size).Select(item => (ulong)item).Where(tree.IsDistinguished)];
            }

            public (TransparencyRequest Request, byte[] Answer, int Variant) Search(TransparencyClient client, uint? version)
            {
                TransparencyRequest request = Value(client.CreateSearchRequest("alice", version));
                uint target = version ?? (uint)Current.Count - 1;
                Prover tree = CreateProver(request);
                _ = version == null ? tree.SearchGreatest(target) : SearchFixed(tree, target);
                int variant = Current[(int)target];
                BinaryLadderStep[] steps = [.. BinaryLadder.GetVersions(target).Select(item => new BinaryLadderStep(
                    Label.Evaluate(item).Proof, item < Current.Count && item != target ? Get(item, Current[(int)item]).Commitment : null))];
                SearchResponse response = new(GetHead(request), version == null ? target : null, Get(target, variant).Opening, Get(target, variant).Value, steps, tree.ToProof(null));
                return (request, WireWriter.Write(writer => response.Write(writer, network.Log.Configuration)), variant);
            }

            public byte[] Monitor(TransparencyRequest request)
            {
                Prover tree = CreateProver(request);
                tree.Monitor(request.Entries.ToDictionary(item => item.Position, item => item.Version), isOwner: false, start: null);
                return WireWriter.Write(new ProofResponse(GetHead(request), tree.ToProof(null)).Write);
            }

            private static ulong SearchFixed(Prover tree, uint target)
            {
                try
                {
                    return tree.SearchFixed(target);
                }
                catch (TransparencyException)
                {
                    return 0;
                }
            }

            private FullTreeHead GetHead(TransparencyRequest request)
            {
                if (request.Last == Size)
                {
                    return new FullTreeHead(null, null);
                }

                return FullTreeHead.Read(new WireReader(Value(network.Log.Answer(new TransparencyRequest(TransparencyRequestType.Distinguished, null)))), network.Log.Configuration);
            }

            private Prover CreateProver(TransparencyRequest request)
            {
                Prover tree = new(network.Log.Configuration, network.Log.Data, request.Last, Label.GetKey, (entry, version) => version < Trees[(int)entry].Count);
                tree.UpdateView();
                return tree;
            }
        }

        private sealed class Prover(TransparencyConfiguration configuration, LogData log, ulong? previousSize, Func<uint, byte[]> getKey, Func<ulong, uint, bool> isIncluded)
            : CombinedTreeProver(configuration, log, previousSize, getKey, isIncluded)
        {
            protected override void Reject(string message, CryptoErrorCode code = CryptoErrorCode.AuthenticationFailed)
            {
                // It goes on, whatever it proves.
            }
        }
    }
}
