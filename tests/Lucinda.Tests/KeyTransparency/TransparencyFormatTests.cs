// <copyright file="TransparencyFormatTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Tests.Messaging;
using System.Globalization;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyFixture;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>
    /// What a log has stored and sent stays valid. The files in Formats contain logs, states, requests and answers, one file per suite. They follow version 06 of the draft: a new version of
    /// it gets new files, and the package must then say that it cannot read old logs.
    /// </summary>
    /// <remarks>To create the files again, set LUCINDA_FORMATS to a directory and run <see cref="NewFile_WorksToo"/>.</remarks>
    public class TransparencyFormatTests
    {
        public static readonly TheoryData<TransparencyCipherSuite> Suites = [TransparencyCipherSuite.P256, TransparencyCipherSuite.Ed25519];

        [Theory]
        [MemberData(nameof(Suites))]
        public void StoredLogsAndAnswers_StayValid(TransparencyCipherSuite suite)
        {
            Check(Load(suite), suite);
        }

        [Theory]
        [MemberData(nameof(Suites))]
        public void NewFile_WorksToo(TransparencyCipherSuite suite)
        {
            FormatFile file = new();
            foreach (TransparencyDeploymentMode mode in Enum.GetValues<TransparencyDeploymentMode>())
            {
                Write(file, mode, suite);
            }

            Check(FormatFile.Parse(file.ToString()), suite);
            if (Environment.GetEnvironmentVariable("LUCINDA_FORMATS") is { Length: > 0 } directory)
            {
                File.WriteAllText(Path.Combine(directory, $"{FileName}{suite}.txt"), file.ToString());
            }
        }

        private static void Write(FormatFile file, TransparencyDeploymentMode mode, TransparencyCipherSuite suite)
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { CipherSuite = suite, MaximumAuditorLag = TimeSpan.FromHours(10) }, mode) { Now = End.AddDays(-2) };
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            TransparencyClient carol = network.CreateClient();
            network.Own(alice, "alice");
            network.Own(carol, "carol");
            network.Update(carol, "carol", "key of Carol");
            network.Update(alice, "alice", "key 1", "key 2");
            Wait(network, 5, TimeSpan.FromHours(8));
            network.Search(bob, "carol");
            network.UpdateDistinguished(bob);
            network.Update(alice, "alice", "key 3");
            Value(network.Log.Refresh());
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                network.Audit();
            }

            network.Search(bob, "alice");
            Wait(network, 1, End - network.Now);

            file.Add($"{mode}/configuration", network.Log.Configuration.Export());
            file.Add($"{mode}/alice", alice.Export());
            file.Add($"{mode}/bob", bob.Export());
            file.Add($"{mode}/log-keys", network.Log.ExportKeys());
            for (ulong i = 0; i < network.Log.Size; i++)
            {
                file.Add($"{mode}/log-entry-{i.ToString("000", CultureInfo.InvariantCulture)}", network.Log.ExportEntry(i));
            }

            file.Add($"{mode}/third-party-key", network.ThirdPartyKey);
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                file.Add($"{mode}/auditor", network.Auditor.Export());
                file.Add($"{mode}/auditor-head", network.AuditorHead!);
                file.Add($"{mode}/auditor-update", Value(network.Log.ExportAuditorUpdate(1)));
            }
            else if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                file.Add($"{mode}/operator", network.Operator.Export());
            }

            Exchange("search", bob.CreateSearchRequest("alice"));
            Exchange("search-version", bob.CreateSearchRequest("alice", 1));
            Exchange("distinguished", alice.CreateDistinguishedRequest());
            Exchange("owner-init", bob.CreateOwnerInitRequest("carol", bob.DistinguishedPositions[^1]));
            Exchange("owner-monitor", alice.CreateOwnerMonitorRequest("alice"));
            if (mode == TransparencyDeploymentMode.ContactMonitoring)
            {
                Exchange("monitor", bob.CreateMonitorRequest("alice"));
            }

            byte[] credential = Value(network.Log.CreateCredential("alice"));
            file.Add($"{mode}/credential-provisional", credential);
            file.Add($"{mode}/credential-standard", Value(network.Log.CreateCredential("carol")));
            TransparencyRequest update = Value(alice.CreateUpdateRequest("alice", Bytes("key 4")));
            if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                file.Add($"{mode}/update-authorized", Value(network.Operator.Authorize(update, _ => { })));

                // The log never gets these. Afterwards it has to skip their versions.
                network.LoseVersions("alice", 2);
            }

            Exchange("update", CryptoResult<TransparencyRequest>.Success(update));
            Assert.False(Value(bob.VerifyCredential(credential)).IsConfirmed);
            Wait(network, 3, TimeSpan.FromHours(10));
            Assert.Equal(Confirmation, network.Now);
            network.UpdateDistinguished(bob);
            file.Add($"{mode}/confirmation-bob", bob.Export());
            file.Add($"{mode}/confirmation-update", Value(network.Log.CreateCredentialUpdate(credential)));

            void Exchange(string name, CryptoResult<TransparencyRequest> request)
            {
                file.Add($"{mode}/{name}-request", Value(request).Export());
                file.Add($"{mode}/{name}-answer", network.Send(Value(request)));
            }
        }

        private static void Wait(TransparencyNetwork network, int count, TimeSpan duration)
        {
            for (; count > 0; count--)
            {
                network.Now += duration;
                Value(network.Log.Refresh());
            }

            if (network.Log.Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                network.Audit();
            }
        }

        private static void Check(FormatFile file, TransparencyCipherSuite suite)
        {
            foreach (TransparencyDeploymentMode mode in Enum.GetValues<TransparencyDeploymentMode>())
            {
                TransparencyConfiguration configuration = Configuration(file, mode);
                Assert.Equal((suite, mode), (configuration.CipherSuite, configuration.Mode));
                Assert.Equal(file[$"{mode}/configuration"], configuration.Export());
                CheckAnswers(file, mode, name => file[$"{mode}/{name}-answer"]);
                CheckCredentials(file, mode);
                CheckLog(file, mode);
            }
        }

        private static void CheckAnswers(FormatFile file, TransparencyDeploymentMode mode, Func<string, byte[]> getAnswer)
        {
            // With a manager, the stored answer skips two versions that got lost.
            uint version = mode == TransparencyDeploymentMode.ThirdPartyManagement ? 5u : 3u;
            TransparencySearchResult found = Value(Client(file, mode, "bob").ProcessSearchResponse(Request(file, mode, "search"), getAnswer("search")));
            Assert.Equal((2u, mode == TransparencyDeploymentMode.ContactMonitoring), (found.Version, found.RequiresMonitoring));
            Assert.Equal(Bytes("key 3"), found.Value);
            found = Value(Client(file, mode, "bob").ProcessSearchResponse(Request(file, mode, "search-version"), getAnswer("search-version")));
            Assert.Equal(1u, found.Version);
            Assert.Equal(Bytes("key 2"), found.Value);

            // These are the entries 0, 1, 3, 5 and 7.
            Assert.Equal(5, Value(Client(file, mode, "alice").ProcessDistinguishedResponse(Request(file, mode, "distinguished"), getAnswer("distinguished"))));
            Assert.Equal(0, Value(Client(file, mode, "bob").ProcessOwnerInitResponse(Request(file, mode, "owner-init"), getAnswer("owner-init"))));
            Assert.True(Value(Client(file, mode, "alice").ProcessOwnerMonitorResponse(Request(file, mode, "owner-monitor"), getAnswer("owner-monitor"))));
            TransparencyUpdateResult update = Value(Client(file, mode, "alice").ProcessUpdateResponse(Request(file, mode, "update"), getAnswer("update")));
            Assert.True(update.IsOwnUpdate);
            Assert.InRange(Assert.Single(update.Versions).Version, 3u, version);
            if (mode == TransparencyDeploymentMode.ContactMonitoring)
            {
                Value(Client(file, mode, "bob").ProcessMonitorResponse(Request(file, mode, "monitor"), getAnswer("monitor")));
            }
        }

        private static void CheckCredentials(FormatFile file, TransparencyDeploymentMode mode)
        {
            TransparencyClient bob = Client(file, mode, "bob");
            TransparencyCredential standard = Value(bob.VerifyCredential(file[$"{mode}/credential-standard"]));
            Assert.Equal(("carol", 0u, true), (standard.Label, standard.Version, standard.IsConfirmed));
            Assert.Equal(Bytes("key of Carol"), standard.Value);
            TransparencyCredential provisional = Value(bob.VerifyCredential(file[$"{mode}/credential-provisional"]));
            Assert.Equal(("alice", 2u, false), (provisional.Label, provisional.Version, provisional.IsConfirmed));
            Assert.Equal(Bytes("key 3"), provisional.Value);
            Assert.True(Value(Client(file, mode, "confirmation-bob").ConfirmCredential(file[$"{mode}/credential-provisional"], file[$"{mode}/confirmation-update"])));
        }

        private static void CheckLog(FormatFile file, TransparencyDeploymentMode mode)
        {
            TransparencyLog log = Log(file, mode);
            CheckAnswers(file, mode, name =>
            {
                TransparencyRequest request = Request(file, mode, name);
                if (name == "update")
                {
                    byte[] updated = mode == TransparencyDeploymentMode.ThirdPartyManagement
                        ? Value(log.AnswerAuthorized(file[$"{mode}/update-authorized"]))
                        : Value(log.AnswerOwner(request));
                    log = Log(file, mode);
                    return updated;
                }

                byte[] answer = Value(log.AnswerOwner(request));
                if (log.Configuration.CipherSuite == TransparencyCipherSuite.Ed25519)
                {
                    // ECDSA signatures are different each time.
                    Assert.Equal(file[$"{mode}/{name}-answer"], answer);
                }

                return answer;
            });

            byte[] key = file[$"{mode}/third-party-key"];
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                TransparencyAuditor auditor = new(log.Configuration, key, () => End);
                Assert.Equal(file[$"{mode}/auditor-update"], Value(log.ExportAuditorUpdate(1)));
                while (auditor.Size < log.Size)
                {
                    Value(auditor.Process(Value(log.ExportAuditorUpdate(auditor.Size))));
                }

                Assert.Equal(file[$"{mode}/auditor"], auditor.Export());
                Assert.Equal(file[$"{mode}/auditor"], Value(TransparencyAuditor.Import(log.Configuration, key, auditor.Export(), () => End)).Export());
                Value(log.SetAuditorTreeHead(Value(auditor.SignTreeHead())));
            }
            else if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                TransparencyServiceOperator serviceOperator = Value(TransparencyServiceOperator.Import(log.Configuration, key, file[$"{mode}/operator"]));
                Assert.Equal(file[$"{mode}/operator"], serviceOperator.Export());
                Value(log.AnswerAuthorized(Value(serviceOperator.Authorize(Request(file, mode, "update"), _ => { }))));
            }
        }
    }
}
