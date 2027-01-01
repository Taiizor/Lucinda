// <copyright file="TransparencySimulationTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>With an honest log, every client must accept every answer, in whatever order things happen.</summary>
    public class TransparencySimulationTests
    {
        [Theory]
        [InlineData(1, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ContactMonitoring, 24, null)]
        [InlineData(2, TransparencyCipherSuite.Ed25519, TransparencyDeploymentMode.ContactMonitoring, 24, null)]
        [InlineData(3, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ContactMonitoring, 3, 30)]
        [InlineData(4, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ContactMonitoring, 0, null)]
        [InlineData(5, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ContactMonitoring, 8, 10)]
        [InlineData(6, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ContactMonitoring, 1000, null)]
        [InlineData(7, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ThirdPartyAuditing, 24, null)]
        [InlineData(8, TransparencyCipherSuite.Ed25519, TransparencyDeploymentMode.ThirdPartyAuditing, 5, 20)]
        [InlineData(9, TransparencyCipherSuite.P256, TransparencyDeploymentMode.ThirdPartyManagement, 24, null)]
        [InlineData(10, TransparencyCipherSuite.Ed25519, TransparencyDeploymentMode.ThirdPartyManagement, 5, 20)]
        public void HonestLog_IsAlwaysAccepted(int seed, TransparencyCipherSuite suite, TransparencyDeploymentMode mode, int windowInHours, int? lifetimeInHours)
        {
            Random random = new(seed);
            TransparencyNetwork network = new(new TransparencyLogOptions
            {
                CipherSuite = suite,
                MaximumBehind = TimeSpan.FromHours(3),
                ReasonableMonitoringWindow = TimeSpan.FromHours(windowInHours),
                MaximumLifetime = lifetimeInHours is int lifetime ? TimeSpan.FromHours(lifetime) : null,
                MaximumAuditorLag = TimeSpan.FromHours(200),
            }, mode);
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                network.Audit();
            }

            string[] labels = ["alice", "bob", "carol", "dave"];
            Dictionary<string, List<string?>> published = labels.ToDictionary(label => label, _ => new List<string?>());
            Dictionary<string, string> pending = [];
            TransparencyClient[] clients = [.. labels.Select(_ => network.CreateClient())];
            Dictionary<string, int> operations = [];
            int value = 0;
            for (int step = 0; step < 250; step++)
            {
                int user = random.Next(clients.Length);
                TransparencyClient client = clients[user];
                string label = labels[random.Next(labels.Length)];
                switch (random.Next(14))
                {
                    case 0:
                    case 1:
                        network.Now += TimeSpan.FromMinutes(random.Next(0, 170));
                        Value(network.Log.Refresh());
                        break;
                    case 2:
                        network.Now += TimeSpan.FromHours(random.Next(0, 30));
                        Value(network.Log.Refresh());
                        break;
                    case 3:
                        if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
                        {
                            network.Audit();
                        }

                        if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
                        {
                            if (random.Next(2) == 0)
                            {
                                // The service operator believes by mistake that the log has stored something. The next change has to skip these versions.
                                network.LoseVersions(labels[user], random.Next(1, 12));
                                pending.Remove(labels[user]);
                                Count("lost");
                                break;
                            }

                            // The log cannot be reached after the service operator has signed something.
                            TransparencyRequest unsent = new(TransparencyRequestType.Update, null, labels[user])
                            {
                                GreatestVersion = network.Log.GetOrCreateLabel(labels[user]).GreatestVersion,
                                Values = [Bytes("value " + value)],
                            };
                            if (network.Operator.Authorize(unsent, _ => { }, skipLostVersions: true).IsSuccess)
                            {
                                pending[labels[user]] = "value " + value++;
                                Count("pending");
                            }

                            break;
                        }

                        // Another device of the user, or an attacker, changes a label.
                        List<KeyValuePair<string, byte[]>> changes = [];
                        for (int i = random.Next(1, 4); i > 0; i--)
                        {
                            string changed = labels[random.Next(labels.Length)];
                            published[changed].Add("value " + value++);
                            changes.Add(new(changed, Bytes(published[changed][^1]!)));
                        }

                        Value(network.Log.Publish(changes));
                        Count("publish");
                        break;
                    case 4:
                        clients[user] = network.Restart(client);
                        if (random.Next(4) == 0)
                        {
                            network.RestartLog();
                        }

                        break;
                    case 5:
                        network.UpdateDistinguished(client);
                        Assert.True(client.DistinguishedPositions.SequenceEqual(client.DistinguishedPositions.Distinct().OrderBy(item => item)));
                        break;
                    case 6:
                    case 7:
                        label = labels[user];
                        if (!client.OwnedLabels.Contains(label))
                        {
                            ulong? start = client.DistinguishedPositions.Count > 0 && random.Next(2) == 0 ? client.DistinguishedPositions[random.Next(client.DistinguishedPositions.Count)] : null;
                            TransparencyRequest request = Value(client.CreateOwnerInitRequest(label, start));
                            Abstractions.CryptoResult<byte[]> answer = network.Log.AnswerOwner(request);
                            if (answer.IsSuccess || start == null || lifetimeInHours == null)
                            {
                                Value(client.ProcessOwnerInitResponse(request, Value(answer)));
                                Count(start == null ? "own" : "own from a position");
                            }

                            break;
                        }

                        CheckUpdate(client, label);
                        break;
                    case 8:
                        foreach (string owned in client.OwnedLabels)
                        {
                            while (!network.MonitorOwned(client, owned))
                            {
                                // The log has stopped either at a new version, or because the answer became too long.
                                TransparencyRequest request = Value(client.CreateUpdateRequest(owned));
                                Abstractions.CryptoResult<byte[]> answer = network.Log.AnswerOwner(request);
                                if (answer.IsSuccess)
                                {
                                    CheckVersions(owned, Value(client.ProcessUpdateResponse(request, answer.Value)));
                                }
                            }

                            Count("owner monitor");
                        }

                        break;
                    case 9:
                        foreach (string monitored in client.MonitoredLabels)
                        {
                            Assert.Equal(network.Monitor(client, monitored), client.MonitoredLabels.Contains(monitored));
                            Count("monitor");
                        }

                        break;
                    default:
                        if (published[label].Count == 0)
                        {
                            break;
                        }

                        uint? version = random.Next(3) == 0 ? (uint)random.Next(published[label].Count) : null;
                        if (version is uint skipped && published[label][(int)skipped] == null)
                        {
                            Assert.True(network.Log.Answer(Value(client.CreateSearchRequest(label, version))).IsFailure);
                            Count("skipped");
                            break;
                        }

                        if (version != null && lifetimeInHours != null && network.Log.Answer(Value(client.CreateSearchRequest(label, version))).IsFailure)
                        {
                            Count("expired");
                            break;
                        }

                        TransparencySearchResult result = network.Search(client, label, version);
                        Assert.Equal(version ?? (uint)published[label].Count - 1, result.Version);
                        Assert.Equal(Bytes(published[label][(int)result.Version]!), result.Value);
                        Count(version == null ? "search" : "search version");
                        Count(result.RequiresMonitoring ? "requires monitoring" : "no monitoring");
                        break;
                }
            }

            string[] expected =
            [
                "own", "update", "owner monitor", "search", "search version",
                .. (string[])(mode == TransparencyDeploymentMode.ThirdPartyManagement ? ["lost", "pending", "skipped", "foreign update"] : ["publish", "foreign update"]),
            ];
            Assert.All(expected, name => Assert.True(operations.GetValueOrDefault(name) > 0, name));

            void Count(string name)
            {
                operations[name] = operations.GetValueOrDefault(name) + 1;
            }

            void CheckUpdate(TransparencyClient client, string label)
            {
                string[] values = [.. Enumerable.Range(0, random.Next(4) == 0 ? random.Next(2, 12) : 1).Select(_ => "value " + value++)];
                while (true)
                {
                    TransparencyUpdateResult update = network.Update(client, label, values);
                    if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
                    {
                        while (update.Versions.Count > 0 && published[label].Count < update.Versions[0].Version)
                        {
                            published[label].Add(null);
                        }

                        if (pending.Remove(label, out string? earlier))
                        {
                            // The values that were authorized before come first, maybe after an entry without values.
                            if (update.Versions.Count == 0)
                            {
                                Count("only skipped");
                                pending.Add(label, earlier);
                                continue;
                            }

                            Assert.False(update.IsOwnUpdate);
                            published[label].Add(earlier);
                        }
                    }

                    if (update.IsOwnUpdate)
                    {
                        Count("update");
                        published[label].AddRange(values);
                        Assert.Equal(published[label].Count - values.Length, (int)update.Versions[0].Version);
                        CheckVersions(label, update);
                        return;
                    }

                    Count("foreign update");
                    CheckVersions(label, update);
                }
            }

            void CheckVersions(string label, TransparencyUpdateResult update)
            {
                Assert.All(update.Versions, item => Assert.Equal(Bytes(published[label][(int)item.Version]!), item.Value));
            }
        }
    }
}
