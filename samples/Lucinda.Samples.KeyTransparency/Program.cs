// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Protocol.Accounts;

namespace Lucinda.Samples.KeyTransparency
{
    /// <summary>
    /// Alice publishes her account in a log. Bob recognizes it without comparing a safety number, and the operator of the server cannot give him a wrong account without being noticed.
    /// </summary>
    internal static class Program
    {
        // A log is about days, so that the sample has a clock of its own.
        private static DateTimeOffset _now = DateTimeOffset.UtcNow;

        private static void Main()
        {
            TransparencyLog log = TransparencyLog.Create(new TransparencyLogOptions(), () => _now).OrThrow();
            byte[] configuration = log.Configuration.Export();
            Wait(log, hours: 40);

            SampleProvider.Title("Alice publishes the fingerprint of her account");
            using AccountMessaging alice = CreateAccount();
            TransparencyClient clientOfAlice = OpenLog(configuration);
            TransparencyRequest request = clientOfAlice.CreateOwnerInitRequest("alice").OrThrow();
            clientOfAlice.ProcessOwnerInitResponse(request, Ask(log, request)).OrThrow();
            request = clientOfAlice.CreateUpdateRequest("alice", alice.GetDeviceList().OrThrow().GetTransparencyValue()).OrThrow();
            TransparencyUpdateResult update = clientOfAlice.ProcessUpdateResponse(request, Ask(log, request)).OrThrow();
            Console.WriteLine($"The log contains version {update.Versions[0].Version} of her key: {update.IsOwnUpdate}");

            SampleProvider.Title("Bob searches Alice. The answer contains a proof");
            using AccountMessaging bob = CreateAccount();
            TransparencyClient clientOfBob = OpenLog(configuration);
            request = clientOfBob.CreateSearchRequest("alice").OrThrow();
            TransparencySearchResult found = clientOfBob.ProcessSearchResponse(request, Ask(log, request)).OrThrow();
            Console.WriteLine($"Bob accepts the account of Alice: {bob.SetProvenDevices("alice", alice.GetDeviceList().OrThrow(), alice.ClaimName("alice").OrThrow(), found.Value).IsSuccess}");
            using AccountMessaging stranger = CreateAccount();
            DeviceList wrongDevices = stranger.GetDeviceList().OrThrow();
            Console.WriteLine($"Bob accepts the account of a stranger: {bob.SetProvenDevices("alice", wrongDevices, stranger.ClaimName("alice").OrThrow(), found.Value).IsSuccess}");
            Console.WriteLine($"Her key is new, so Bob keeps an eye on it: {found.RequiresMonitoring}");

            SampleProvider.Title("A day later");
            Wait(log, hours: 30);
            request = clientOfBob.CreateMonitorRequest("alice").OrThrow();
            Console.WriteLine($"Bob has to continue: {clientOfBob.ProcessMonitorResponse(request, Ask(log, request)).OrThrow()}");
            Console.WriteLine($"Alice finds only her own key: {CheckOwnName(log, clientOfAlice)}");

            SampleProvider.Title("Alice writes to Carol, who does not have to ask the log about her");
            TransparencyClient clientOfCarol = OpenLog(configuration);
            request = clientOfCarol.CreateDistinguishedRequest().OrThrow();
            clientOfCarol.ProcessDistinguishedResponse(request, Ask(log, request)).OrThrow();
            byte[] credential = log.CreateCredential("alice").OrThrow();
            TransparencyCredential proven = clientOfCarol.VerifyCredential(credential).OrThrow();
            Console.WriteLine($"The proof for the key of {proven.Label} is valid: {proven.IsConfirmed}, with {credential.Length} bytes");

            SampleProvider.Title("The operator adds a wrong key for Alice");
            log.Publish([new KeyValuePair<string, byte[]>("alice", wrongDevices.GetTransparencyValue())]).OrThrow();
            Wait(log, hours: 30);
            Console.WriteLine($"Alice finds only her own key: {CheckOwnName(log, clientOfAlice)}");
            request = clientOfAlice.CreateUpdateRequest("alice").OrThrow();
            update = clientOfAlice.ProcessUpdateResponse(request, Ask(log, request)).OrThrow();
            Console.WriteLine($"Somebody else has published version {update.Versions[0].Version}: {!update.IsOwnUpdate}");
        }

        private static bool CheckOwnName(TransparencyLog log, TransparencyClient client)
        {
            TransparencyRequest request = client.CreateOwnerMonitorRequest("alice").OrThrow();
            return client.ProcessOwnerMonitorResponse(request, Ask(log, request)).OrThrow();
        }

        /// <summary>Sends a request to the server, and returns the answer. A real server has to know who has sent the request.</summary>
        private static byte[] Ask(TransparencyLog log, TransparencyRequest request)
        {
            TransparencyRequest received = TransparencyRequest.Import(request.Export()).OrThrow();
            return (received.RequiresOwner ? log.AnswerOwner(received) : log.Answer(received)).OrThrow();
        }

        /// <summary>The server adds an entry every hour, even when nothing changes.</summary>
        private static void Wait(TransparencyLog log, int hours)
        {
            for (; hours > 0; hours--)
            {
                _now += TimeSpan.FromHours(1);
                log.Refresh().OrThrow();
            }
        }

        private static TransparencyClient OpenLog(byte[] configuration)
        {
            return new TransparencyClient(TransparencyConfiguration.Import(configuration).OrThrow(), () => _now);
        }

        private static AccountMessaging CreateAccount()
        {
            AccountMessaging account = new(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
            account.CreateAccount().OrThrow();
            return account;
        }
    }
}
