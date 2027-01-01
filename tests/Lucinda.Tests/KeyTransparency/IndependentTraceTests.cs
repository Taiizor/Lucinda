// <copyright file="IndependentTraceTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using System.Text.Json;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>
    /// The log and the client share the algorithms, so that they would also share a misunderstanding of the draft. Therefore a second implementation was written in Python from the text of the
    /// draft alone. The file contains random logs and requests, and what this implementation expects a proof to contain: the entries whose timestamps it needs, the versions that it looks up
    /// in each entry, and the nodes of the log tree, all in their order.
    /// </summary>
    public class IndependentTraceTests
    {
        [Fact]
        public void Proofs_ContainWhatAnotherImplementationExpects()
        {
            using Stream stream = typeof(IndependentTraceTests).Assembly.GetManifestResourceStream("Formats/KeyTransparency-draft06-traces")!;
            using StreamReader reader = new(stream);
            int count = 0;
            while (reader.ReadLine() is { } line)
            {
                using JsonDocument document = JsonDocument.Parse(line);
                Check(document.RootElement, line);
                count++;
            }

            Assert.Equal(287, count);
        }

        private static void Check(JsonElement trace, string line)
        {
            ulong[] timestamps = [.. trace.GetProperty("ts").EnumerateArray().Select(item => item.GetUInt64())];
            ulong[] positions = [.. trace.GetProperty("where").EnumerateArray().Select(item => item.GetUInt64())];
            ulong? previous = ReadNumber(trace.GetProperty("last"));
            LogData log = new();
            PrefixNode? prefixTree = null;
            for (int entry = 0; entry < timestamps.Length; entry++)
            {
                for (int version = 0; version < positions.Length; version++)
                {
                    prefixTree = positions[version] == (ulong)entry ? PrefixTree.Insert(prefixTree, new PrefixLeaf(TestLog.GetKey((uint)version), new byte[32])) : prefixTree;
                }

                log.Append(timestamps[entry], prefixTree);
            }

            TransparencyConfiguration configuration = new()
            {
                ReasonableMonitoringWindow = TimeSpan.FromMilliseconds(trace.GetProperty("rmw").GetInt32()),
                MaximumLifetime = ReadNumber(trace.GetProperty("ml")) is ulong lifetime ? TimeSpan.FromMilliseconds(lifetime) : null,
            };
            TracingProver tree = new(configuration, log, previous, (entry, version) => version < (uint)positions.Length && positions[version] <= entry);
            string? result = null;
            bool isRejected = false;
            try
            {
                tree.UpdateView();
                result = Run(tree, trace.GetProperty("op").GetString()!, trace.GetProperty("p"), positions);
            }
            catch (TransparencyException)
            {
                isRejected = true;
            }

            Assert.True(trace.GetProperty("error").GetBoolean() == isRejected, line);
            Assert.True(trace.GetProperty("provided").GetRawText() == JsonText(tree.Provided), $"{line}\n{JsonText(tree.Provided)}");
            string proofs = $"[{string.Join(",", tree.Proofs.Select(proof => $"[{proof.Entry},{JsonText(proof.Versions)}]"))}]";
            Assert.True(trace.GetProperty("proofs").GetRawText() == proofs, $"{line}\n{proofs}");
            if (!isRejected)
            {
                string plan = $"[{string.Join(",", tree.GetInclusion(ReadNumber(trace.GetProperty("aud"))).Select(subtree => $"[{subtree.Start},{subtree.Size}]"))}]";
                Assert.True(trace.GetProperty("plan").GetRawText() == plan, $"{line}\n{plan}");
                Assert.True(result == null || trace.GetProperty("result").GetRawText() == result, $"{line}\n{result}");
            }
        }

        /// <summary>Runs an algorithm, and returns its result if the draft defines one.</summary>
        private static string? Run(TracingProver tree, string operation, JsonElement parameter, ulong[] positions)
        {
            switch (operation)
            {
                case "greatest":
                    return JsonText([tree.SearchGreatest(parameter.GetUInt32())])[1..^1];
                case "fixed":
                    return JsonText([tree.SearchFixed(parameter.GetUInt32())])[1..^1];
                case "distinguished":
                    tree.GetRecentDistinguished(ReadNumber(parameter), int.MaxValue);
                    return null;
                case "owner_init":
                    List<ulong> entries = tree.GetOwnerEntries(parameter.GetUInt64());
                    foreach (ulong entry in entries)
                    {
                        tree.VerifyGreatest(entry, GetGreatest(entry));
                    }

                    return JsonText(entries);
                case "owner_monitor":
                    List<ulong> verified = [];
                    int limit = parameter.GetProperty("limit").GetInt32();
                    tree.MonitorOwned(ReadNumber(parameter.GetProperty("start")), GetGreatest, _ => tree.Proofs.Count >= limit, verified.Add);
                    return JsonText(verified);
                case "contact":
                    return Describe(tree.Monitor(ReadMap(parameter), isOwner: false, start: null));
                case "contact_owner":
                    ulong? start = ReadNumber(parameter.GetProperty("start"));
                    string monitored = Describe(tree.Monitor(ReadMap(parameter.GetProperty("map")), isOwner: true, start));
                    tree.MonitorOwned(start, GetGreatest, _ => false, _ => { });
                    return monitored;
                case "update":
                    ulong position = parameter.GetUInt64();
                    uint? previous = position == 0 ? null : GetGreatest(position - 1);
                    uint count = GetGreatest(position)!.Value + 1 - (previous + 1 ?? 0);
                    tree.VerifyUpdate(position, previous, previous is uint version ? positions[version] : null, count, GetGreatest);
                    return null;
                default:
                    throw new InvalidOperationException(operation);
            }

            uint? GetGreatest(ulong entry)
            {
                int index = Array.FindLastIndex(positions, position => position <= entry);
                return index < 0 ? null : (uint)index;
            }

            static SortedDictionary<ulong, uint> ReadMap(JsonElement map)
            {
                return new SortedDictionary<ulong, uint>(map.EnumerateArray().ToDictionary(item => item[0].GetUInt64(), item => item[1].GetUInt32()));
            }

            static string Describe(List<MonitoredVersion> versions)
            {
                return $"[{string.Join(",", versions.OrderBy(item => item.Position).Select(item => $"[{item.Position},{item.Version}]"))}]";
            }
        }

        private static ulong? ReadNumber(JsonElement value)
        {
            return value.ValueKind == JsonValueKind.Null ? null : value.GetUInt64();
        }

        private static string JsonText<T>(IEnumerable<T> numbers)
        {
            return $"[{string.Join(",", numbers)}]";
        }

        /// <summary>Notes what the algorithms ask for.</summary>
        private sealed class TracingProver(TransparencyConfiguration configuration, LogData log, ulong? previousSize, Func<ulong, uint, bool> isIncluded)
            : CombinedTreeProver(configuration, log, previousSize, TestLog.GetKey, isIncluded)
        {
            private readonly LogData _log = log;
            private readonly HashSet<ulong> _known = previousSize is ulong previous ? [.. ImplicitSearchTree.GetFrontier(previous)] : [];

            public List<ulong> Provided { get; } = [];

            public List<(ulong Entry, List<uint> Versions)> Proofs { get; } = [];

            public List<Subtree> GetInclusion(ulong? auditorSize)
            {
                List<Subtree> subtrees = [];
                _ = new LogTreeProof(
                    Size,
                    PreviousSize,
                    PreviousSize is ulong previous ? _log.Tree.GetFullSubtreeValues(previous) : [],
                    Provided.ToDictionary(entry => entry, entry => _log.GetEntry(entry).GetValue()),
                    auditorSize,
                    subtree =>
                    {
                        subtrees.Add(subtree);
                        return _log.Tree.GetValue(subtree);
                    });
                return subtrees;
            }

            protected override ulong GetTimestamp(ulong entry)
            {
                if (_known.Add(entry))
                {
                    Provided.Add(entry);
                }

                return base.GetTimestamp(entry);
            }

            protected override ILookups BeginLookups(ulong entry)
            {
                Proofs.Add((entry, []));
                return new TracingLookups(base.BeginLookups(entry), Proofs[^1].Versions);
            }

            private sealed class TracingLookups(ILookups lookups, List<uint> versions) : ILookups
            {
                public bool Next(uint version)
                {
                    versions.Add(version);
                    return lookups.Next(version);
                }

                public void End()
                {
                    lookups.End();
                }
            }
        }
    }
}
