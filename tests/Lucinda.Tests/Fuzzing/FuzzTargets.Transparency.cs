// <copyright file="FuzzTargets.Transparency.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Tests.KeyTransparency;
using Lucinda.Tests.Messaging;

namespace Lucinda.Tests.Fuzzing
{
    /// <summary>The targets of the package for key transparency.</summary>
    internal static partial class FuzzTargets
    {
        private static IEnumerable<FuzzTarget> Transparency()
        {
            const TransparencyDeploymentMode Contact = TransparencyDeploymentMode.ContactMonitoring;
            const TransparencyDeploymentMode Managed = TransparencyDeploymentMode.ThirdPartyManagement;
            const TransparencyDeploymentMode Audited = TransparencyDeploymentMode.ThirdPartyAuditing;
            FormatFile file = TransparencyFixture.Load(TransparencyCipherSuite.P256);
            string[] requests = ["search", "search-version", "monitor", "owner-init", "owner-monitor", "update", "distinguished"];

            // What users get from the log or from each other. Another input may only be accepted when it has the same meaning: an answer can contain commitments that nothing depends on.
            yield return Answer("kt-search", Contact, "bob", "search", (client, request, data) => Describe(client.ProcessSearchResponse(request, data)));
            yield return Answer("kt-search-audited", Audited, "bob", "search-version", (client, request, data) => Describe(client.ProcessSearchResponse(request, data)));
            yield return Answer("kt-monitor", Contact, "bob", "monitor", (client, request, data) => Describe(client.ProcessMonitorResponse(request, data)));
            yield return Answer("kt-owner-init", Contact, "bob", "owner-init", (client, request, data) => Describe(client.ProcessOwnerInitResponse(request, data)));
            yield return Answer("kt-owner-monitor", Contact, "alice", "owner-monitor", (client, request, data) => Describe(client.ProcessOwnerMonitorResponse(request, data)));
            yield return Answer("kt-update", Managed, "alice", "update", (client, request, data) => Describe(client.ProcessUpdateResponse(request, data)));
            yield return Answer("kt-distinguished", Contact, "alice", "distinguished", (client, request, data) => Describe(client.ProcessDistinguishedResponse(request, data)));

            byte[] provisional = file[$"{Contact}/credential-provisional"];
            byte[][] credentials = [file[$"{Contact}/credential-standard"], provisional];
            TransparencyClient bob = TransparencyFixture.Client(file, Contact, "bob");
            string?[] proven = [.. credentials.Select(credential => Describe(bob.VerifyCredential(credential)))];
            yield return new("kt-credential", credentials, data =>
            {
                string? result = Describe(bob.VerifyCredential(data));
                if (result != null && Array.IndexOf(proven, result) < 0)
                {
                    throw new FuzzFindingException($"kt-credential has accepted {Convert.ToHexString(data)}.");
                }

                bob.RemovePendingCredential(data);
            });
            byte[] confirmation = file[$"{Contact}/confirmation-update"];
            TransparencyClient confirming = TransparencyFixture.Client(file, Contact, "confirmation-bob");
            yield return new("kt-credential-update", [confirmation], data =>
            {
                if (confirming.ConfirmCredential(provisional, data).IsSuccess)
                {
                    RequireSame(confirmation, data);
                    confirming = TransparencyFixture.Client(file, Contact, "confirmation-bob");
                }
            });
            yield return new("kt-distinguished-head", [[1, .. new byte[32]]], data => confirming.CompareDistinguishedHead(data));

            // What a log gets from users. It may refuse a request, but must not fail.
            TransparencyLog log = TransparencyFixture.Log(file, Contact);
            ulong size = log.Size;
            yield return new("kt-request", [.. requests.Select(name => file[$"{Contact}/{name}-request"])], data =>
            {
                CryptoResult<TransparencyRequest> request = TransparencyRequest.Import(data);
                if (request.IsSuccess)
                {
                    RequireSame(data, request.Value.Export());
                    log.AnswerOwner(request.Value);
                    log = log.Size == size ? log : TransparencyFixture.Log(file, Contact);
                }
            });
            yield return new("kt-credential-request", [provisional], data => log.CreateCredentialUpdate(data));
            TransparencyLog managed = TransparencyFixture.Log(file, Managed);
            byte[] authorized = file[$"{Managed}/update-authorized"];
            yield return new("kt-authorized", [authorized], data =>
            {
                managed.AnswerAuthorized(data);
                managed = managed.Size == size ? managed : TransparencyFixture.Log(file, Managed);
            });
            TransparencyLog audited = TransparencyFixture.Log(file, Audited);
            yield return new("kt-auditor-head", [file[$"{Audited}/auditor-head"]], data => audited.SetAuditorTreeHead(data));

            // What an auditor gets from a log
            byte[] key = file[$"{Audited}/third-party-key"];
            TransparencyAuditor auditor = CreateAuditor();
            yield return new("kt-auditor-update", [file[$"{Audited}/auditor-update"]], data =>
            {
                if (auditor.Process(data).IsSuccess)
                {
                    auditor = CreateAuditor();
                }
            });

            // What everybody has stored. Somebody could have damaged it.
            yield return new("kt-configuration", [file[$"{Contact}/configuration"], file[$"{Managed}/configuration"], file[$"{Audited}/configuration"]], data =>
            {
                CryptoResult<TransparencyConfiguration> configuration = TransparencyConfiguration.Import(data);
                if (configuration.IsSuccess)
                {
                    RequireSame(data, configuration.Value.Export());
                }
            });
            TransparencyRequest search = TransparencyFixture.Request(file, Contact, "search");
            byte[] found = file[$"{Contact}/search-answer"];
            yield return new("kt-client-state", [file[$"{Contact}/bob"], file[$"{Contact}/alice"], file[$"{Contact}/confirmation-bob"]], data =>
            {
                CryptoResult<TransparencyClient> client = TransparencyClient.Import(bob.Configuration, data, () => TransparencyFixture.End);
                if (client.IsSuccess)
                {
                    client.Value.Export();
                    client.Value.ProcessSearchResponse(search, found);
                    client.Value.ConfirmCredential(provisional, confirmation);
                }
            });
            yield return new("kt-auditor-state", [file[$"{Audited}/auditor"]], data =>
            {
                CryptoResult<TransparencyAuditor> restored = TransparencyAuditor.Import(auditor.Configuration, key, data);
                if (restored.IsSuccess)
                {
                    restored.Value.Process(file[$"{Audited}/auditor-update"]);
                    restored.Value.Export();
                }
            });
            yield return new("kt-operator-state", [file[$"{Managed}/operator"]], data =>
                TransparencyServiceOperator.Import(managed.Configuration, file[$"{Managed}/third-party-key"], data));
            byte[] logKeys = file[$"{Contact}/log-keys"];
            byte[][] entries = [file[$"{Contact}/log-entry-000"], file[$"{Contact}/log-entry-001"]];
            yield return new("kt-log-entry", [entries[1]], data => TransparencyLog.Import(logKeys, [entries[0], data, data]));
            yield return new("kt-log-keys", [logKeys], data =>
            {
                CryptoResult<TransparencyLog> restored = TransparencyLog.Import(data, entries, () => TransparencyFixture.End);
                if (restored.IsSuccess)
                {
                    restored.Value.Refresh();
                    restored.Value.AnswerOwner(new TransparencyRequest(TransparencyRequestType.OwnerInit, null, "alice"));
                }
            });

            FuzzTarget Answer(
                string name, TransparencyDeploymentMode mode, string user, string operation, Func<TransparencyClient, TransparencyRequest, byte[], string?> process)
            {
                byte[] answer = file[$"{mode}/{operation}-answer"];
                TransparencyRequest request = TransparencyFixture.Request(file, mode, operation);
                TransparencyClient client = TransparencyFixture.Client(file, mode, user);
                string? expected = process(client, request, answer);
                byte[] state = client.Export();
                client = TransparencyFixture.Client(file, mode, user);
                return new(name, [answer], data =>
                {
                    string? result = process(client, request, data);
                    if (result == null)
                    {
                        return;
                    }

                    if (result != expected || !client.Export().AsSpan().SequenceEqual(state))
                    {
                        throw new FuzzFindingException($"{name} has accepted {Convert.ToHexString(data)}.");
                    }

                    client = TransparencyFixture.Client(file, mode, user);
                });
            }

            TransparencyAuditor CreateAuditor()
            {
                TransparencyAuditor result = new(TransparencyFixture.Configuration(file, Audited), key);
                return result.Process(audited.ExportAuditorUpdate(0).Value).IsSuccess ? result : throw new InvalidOperationException("The auditor does not accept the first entry.");
            }
        }

        /// <summary>Returns everything that the application gets, or <c>null</c> after an error.</summary>
        private static string? Describe<T>(CryptoResult<T> result)
        {
            return result.IsFailure ? null : result.Value switch
            {
                TransparencySearchResult found => $"{found.Label} {found.Version} {Convert.ToHexString(found.Value)} {found.RequiresMonitoring}",
                TransparencyCredential proven => $"{proven.Label} {proven.Version} {Convert.ToHexString(proven.Value)} {proven.IsConfirmed}",
                TransparencyUpdateResult update => $"{update.IsOwnUpdate} {update.IsProven} {string.Join(" ", update.Versions.Select(version => $"{version.Version} {Convert.ToHexString(version.Value)}"))}",
                _ => result.Value!.ToString(),
            };
        }
    }
}
