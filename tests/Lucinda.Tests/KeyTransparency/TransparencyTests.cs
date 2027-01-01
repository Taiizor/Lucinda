// <copyright file="TransparencyTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    public class TransparencyTests
    {
        public static readonly TheoryData<TransparencyCipherSuite> Suites = [TransparencyCipherSuite.P256, TransparencyCipherSuite.Ed25519];

        [Theory]
        [MemberData(nameof(Suites))]
        public void Search_FindsWhatTheOwnerHasPublished_AndMonitoringEnds(TransparencyCipherSuite suite)
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { CipherSuite = suite });

            // The second entry is the root of the search tree, which is always distinguished. The label gets into the third one.
            Value(network.Log.Refresh());
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            Assert.Equal(-1, network.Own(alice, "alice"));
            TransparencyUpdateResult update = network.Update(alice, "alice", "key 1");
            Assert.True(update.IsOwnUpdate);
            Assert.Equal(0u, Assert.Single(update.Versions).Version);

            TransparencySearchResult result = network.Search(bob, "alice");
            Assert.Equal(("alice", 0u), (result.Label, result.Version));
            Assert.Equal(Bytes("key 1"), result.Value);
            Assert.True(result.RequiresMonitoring);
            Assert.Equal(["alice"], bob.MonitoredLabels);

            // After the monitoring window there is a distinguished entry, which the owner checks as well.
            for (int hour = 0; hour < 60; hour++)
            {
                network.Now += TimeSpan.FromHours(1);
                Value(network.Log.Refresh());
                if (hour % 20 == 10)
                {
                    Assert.True(network.MonitorOwned(alice, "alice"));
                }
            }

            Assert.False(network.Monitor(bob, "alice"));
            Assert.Empty(bob.MonitoredLabels);
            Assert.False(network.Search(bob, "alice").RequiresMonitoring);

            network.Update(alice, "alice", "key 2");
            result = network.Search(bob, "alice");
            Assert.Equal(1u, result.Version);
            Assert.Equal(Bytes("key 2"), result.Value);
            Assert.Equal(Bytes("key 1"), network.Search(bob, "alice", 0).Value);
        }

        [Fact]
        public void Owner_LearnsAboutVersionsOfOthers()
        {
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key 1");
            Value(network.Log.Publish([new("alice", Bytes("wrong key")), new("alice", Bytes("another wrong key"))]));

            // The client does not accept its own change before it knows the others.
            TransparencyUpdateResult update = network.Update(alice, "alice", "key 2");
            Assert.False(update.IsOwnUpdate);
            Assert.Equal([1u, 2u], update.Versions.Select(version => version.Version));
            Assert.Equal(Bytes("wrong key"), update.Versions[0].Value);
            update = network.Update(alice, "alice", "key 2");
            Assert.True(update.IsOwnUpdate);
            Assert.Equal(3u, Assert.Single(update.Versions).Version);

            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice"));
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.AnswerOwner(request).ErrorCode);
        }

        [Fact]
        public void Owner_IsStoppedByAnUnknownVersion_UntilItIsProcessed()
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.Zero });
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");

            // All entries are distinguished, so that monitoring and not the update proves the version.
            Assert.False(network.Update(alice, "alice", "key 1").IsProven);
            Assert.True(network.MonitorOwned(alice, "alice"));
            Value(network.Log.Publish([new("alice", Bytes("wrong key"))]));
            Assert.False(network.MonitorOwned(alice, "alice"));
            Assert.False(network.MonitorOwned(alice, "alice"));
            Assert.False(network.Update(alice, "alice").IsOwnUpdate);
            Assert.True(network.MonitorOwned(alice, "alice"));
        }

        /// <summary>A new version is monitored until a distinguished entry has it, and the owner has checked this entry.</summary>
        [Fact]
        public void Owner_MonitorsANewVersion_UntilItIsInADistinguishedEntry()
        {
            TransparencyNetwork network = new();
            Value(network.Log.Refresh());
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");

            // The entry before the new one is distinguished, and the proof leaves it out. So the position is only certain after the next answer.
            Assert.False(network.Update(alice, "alice", "key 1").IsProven);
            Assert.Empty(GetEntries());
            Assert.True(network.MonitorOwned(alice, "alice"));
            Assert.Equal([(2ul, 0u)], GetEntries());

            // The log stops before the next distinguished entry, because Alice does not know what it contains.
            Value(network.Log.Publish([new("alice", Bytes("wrong key"))]));
            for (int hour = 0; hour < 30; hour++)
            {
                network.Now += TimeSpan.FromHours(1);
                Value(network.Log.Refresh());
            }

            Assert.False(network.MonitorOwned(alice, "alice"));
            Assert.Equal([(2ul, 0u)], GetEntries());
            network.Update(alice, "alice");
            Assert.True(network.MonitorOwned(alice, "alice"));
            Assert.Empty(GetEntries());

            (ulong Position, uint Version)[] GetEntries()
            {
                return Value(alice.CreateOwnerMonitorRequest("alice")).Entries;
            }
        }

        [Fact]
        public void Client_RejectsAnOldOrFutureLog()
        {
            TransparencyNetwork network = new();
            Value(network.Log.Publish([new("alice", Bytes("key"))]));
            TransparencyClient bob = network.CreateClient();
            network.Search(bob, "alice");
            DateTimeOffset start = network.Now;
            foreach ((TimeSpan offset, bool isValid) in ((TimeSpan, bool)[])
            [
                (TimeSpan.FromHours(1), true),
                (TimeSpan.FromHours(1) + TimeSpan.FromMilliseconds(1), false),
                (TimeSpan.FromMinutes(-5), true),
                (TimeSpan.FromMinutes(-5) - TimeSpan.FromMilliseconds(1), false),
            ])
            {
                network.Now = start + offset;
                Assert.Equal(isValid, network.TrySearch(bob, "alice").IsSuccess);
                Assert.Equal(isValid, network.TrySearch(network.CreateClient(), "alice").IsSuccess);
            }
        }

        [Fact]
        public void Search_ForAnExpiredVersion_Fails()
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.FromHours(4), MaximumLifetime = TimeSpan.FromHours(20) });
            Value(network.Log.Publish([new("alice", Bytes("key 1"))]));
            Value(network.Log.Publish([new("alice", Bytes("key 2"))]));
            TransparencyClient bob = network.CreateClient();
            Assert.Equal(Bytes("key 1"), network.Search(bob, "alice", 0).Value);
            for (int hour = 0; hour < 40; hour++)
            {
                network.Now += TimeSpan.FromHours(1);
                Value(network.Log.Refresh());
            }

            CryptoResult<byte[]> answer = network.Log.Answer(Value(bob.CreateSearchRequest("alice", 0)));
            Assert.Equal(CryptoErrorCode.General, answer.ErrorCode);

            // The newest version does not expire.
            Assert.Equal(Bytes("key 2"), network.Search(bob, "alice", 1).Value);
            Assert.Equal(Bytes("key 2"), network.Search(bob, "alice").Value);
        }

        [Fact]
        public void Requests_ThatMakeNoSense_AreRejected()
        {
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateSearchRequest(new string('ü', 128)).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateSearchRequest("\uD800").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateSearchRequest("").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateMonitorRequest("alice").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateUpdateRequest("alice", Bytes("key")).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateOwnerMonitorRequest("alice").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.Answer(Value(alice.CreateSearchRequest("alice"))).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.Answer(Value(alice.CreateOwnerInitRequest("alice"))).ErrorCode);

            network.Own(alice, "alice");
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.CreateOwnerInitRequest("alice").ErrorCode);

        }

        /// <summary>An answer that comes late does not belong to the state of the client anymore. This is an error of the application, and says nothing about the log.</summary>
        [Fact]
        public void Answers_InTheWrongOrder_AreRejected()
        {
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            Value(network.Log.Publish([new("bob", Bytes("key of Bob"))]));
            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice", Bytes("key")));
            byte[] answer = network.Send(request);
            network.Search(alice, "bob");
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.ProcessUpdateResponse(request, answer).ErrorCode);

            // Here the log stays the same, but the client learns something about the label.
            TransparencyRequest monitor = Value(alice.CreateOwnerMonitorRequest("alice"));
            byte[] monitorAnswer = network.Send(monitor);
            request = Value(alice.CreateUpdateRequest("alice"));
            answer = network.Send(request);
            Assert.True(alice.ProcessUpdateResponse(request, answer).IsSuccess);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.ProcessUpdateResponse(request, answer).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.ProcessOwnerMonitorResponse(monitor, monitorAnswer).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, alice.ProcessSearchResponse(request, answer).ErrorCode);
        }

        [Fact]
        public void Log_RejectsRequestsThatClaimTooMuch()
        {
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key 1");
            network.Update(alice, "alice", "key 2");
            Value(network.Log.Refresh());
            ulong size = network.Log.Size;
            Assert.Equal(4ul, size);
            TransparencyRequest[] requests =
            [
                new(TransparencyRequestType.Search, size + 1, "alice"),
                new(TransparencyRequestType.Search, 0, "alice"),
                new(TransparencyRequestType.Search, size, "alice") { Version = 2 },
                new(TransparencyRequestType.Search, size, "nobody"),
                new(TransparencyRequestType.Monitor, size, "nobody"),
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(2, 2)] },
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(size, 1)] },
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(0, 0)] },
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(2, 1), (1, 0)] },
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(1, 0), (1, 0)] },
                new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(1, 1), (2, 1)] },
                new(TransparencyRequestType.OwnerInit, size, "alice") { Start = size },
                new(TransparencyRequestType.OwnerInit, size, "alice") { Start = 2 },
                new(TransparencyRequestType.OwnerMonitor, size, "alice") { Start = size, GreatestVersion = 1 },
                new(TransparencyRequestType.OwnerMonitor, size, "alice") { GreatestVersion = 2 },
                new(TransparencyRequestType.OwnerMonitor, size, "alice") { Start = 1 },
                new(TransparencyRequestType.Update, size, "alice") { GreatestVersion = 2, Values = [[1]] },
                new(TransparencyRequestType.Update, size, "alice") { GreatestVersion = 1 },
                new(TransparencyRequestType.Update, size, "alice") { GreatestVersion = 1, Values = [.. Enumerable.Repeat<byte[]>([1], 101)] },
            ];
            for (int i = 0; i < requests.Length; i++)
            {
                TransparencyRequest received = Value(TransparencyRequest.Import(requests[i].Export()));
                CryptoResult<byte[]> answer = network.Log.AnswerOwner(received);
                Assert.True(answer.ErrorCode == CryptoErrorCode.InvalidArgument, $"Request {i}: {answer.ErrorCode}");
                if (received.RequiresOwner)
                {
                    Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.Answer(received).ErrorCode);
                }
            }

            Assert.Equal(size, network.Log.Size);
            Value(network.Log.AnswerOwner(new(TransparencyRequestType.Monitor, size, "alice") { Entries = [(1, 0), (2, 1)] }));
        }

        [Fact]
        public void State_OfAnotherLog_IsRejected()
        {
            TransparencyNetwork network = new();
            Value(network.Log.Publish([new("alice", Bytes("key"))]));
            TransparencyClient client = network.CreateClient();
            network.Search(client, "alice");
            Assert.Equal(CryptoErrorCode.InvalidFormat, TransparencyClient.Import(new TransparencyNetwork().Log.Configuration, client.Export()).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidFormat, TransparencyClient.Import(client.Configuration, client.Export()[1..]).ErrorCode);
            Assert.Equal(client.Export(), network.Restart(client).Export());
        }
    }
}
