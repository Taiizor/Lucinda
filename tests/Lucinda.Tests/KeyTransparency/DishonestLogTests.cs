// <copyright file="DishonestLogTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using System.Globalization;
using System.Security.Cryptography;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>
    /// A log that has its private keys, and lies. In these tests a stranger, usually the operator of the log, publishes a wrong key for Alice, and somebody has to notice it.
    /// </summary>
    public class DishonestLogTests
    {
        private readonly TransparencyNetwork _network = new(new TransparencyLogOptions { CipherSuite = TransparencyCipherSuite.Ed25519 });
        private readonly TransparencyClient _alice;
        private readonly TransparencyClient _bob;
        private readonly PrefixNode _honestTree;

        public DishonestLogTests()
        {
            _alice = _network.CreateClient();
            _bob = _network.CreateClient();
            Wait(3);
            _network.Own(_alice, "alice");
            _network.Update(_alice, "alice", "key");
            _honestTree = _network.Log.Data.CurrentPrefixTree!;
        }

        private LabelData Label => _network.Log.GetOrCreateLabel("alice");

        [Fact]
        public void WrongKey_IsNoticedByTheOwner()
        {
            PublishWrongKey();
            HideVersion();

            // Bob was not online when the key was wrong, so that only Alice can find it.
            Wait(30);
            AssertDishonest(MonitorOwned());
        }

        [Fact]
        public void WrongKey_ThatIsRemovedLater_IsNoticedByTheContact()
        {
            PublishWrongKey();
            StoredVersion wrong = Label.Versions[1];
            TransparencySearchResult result = _network.Search(_bob, "alice");
            Assert.Equal(Bytes("wrong key"), result.Value);
            Assert.True(result.RequiresMonitoring);

            // Alice cannot know about it, because she only sees the time after.
            HideVersion();
            Wait(30, _honestTree);
            Assert.True(_network.MonitorOwned(_alice, "alice"));

            Label.Versions.Add(wrong);
            TransparencyRequest request = Value(_bob.CreateMonitorRequest("alice"));
            AssertDishonest(_bob.ProcessMonitorResponse(request, _network.Send(request)));
            Assert.Equal(["alice"], _bob.MonitoredLabels);
        }

        [Fact]
        public void WrongKey_ThatIsReplacedLater_IsNoticedByBoth()
        {
            PublishWrongKey();
            _network.Search(_bob, "alice");

            // The log replaces the value of the version. It tells Alice the new value, and claims that it was created now.
            StoredVersion wrong = Label.Versions[1];
            byte[] opening = RandomNumberGenerator.GetBytes(16);
            LabelValue value = new(Bytes("key 2"), []);
            StoredVersion right = wrong with { Position = _network.Log.Size, Opening = opening, Value = value, Commitment = value.Commit(_network.Log.Configuration, opening, "alice", 1) };
            _network.Log.Data.Append(Timestamp(), PrefixTree.Insert(_honestTree, new PrefixLeaf(right.Key, right.Commitment)));
            Label.Versions[1] = right;

            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice"));
            AssertDishonest(_alice.ProcessUpdateResponse(request, _network.Send(request)));

            Label.Versions[1] = wrong;
            Wait(30);
            request = Value(_bob.CreateMonitorRequest("alice"));
            AssertDishonest(_bob.ProcessMonitorResponse(request, _network.Send(request)));
        }

        [Fact]
        public void NewVersion_ThatTheLogHides_IsNoticedByTheSearch()
        {
            _network.Update(_alice, "alice", "key 2");
            HideVersion();
            AssertDishonest(_network.TrySearch(_bob, "alice"));
            Assert.Empty(_bob.MonitoredLabels);

            // The same is true for somebody who has never used the log before.
            AssertDishonest(_network.TrySearch(_network.CreateClient(), "alice"));
        }

        [Fact]
        public void WrongValue_ForTheOwner_IsNoticed()
        {
            Assert.True(_network.MonitorOwned(_alice, "alice"));
            PublishWrongKey();
            StoredVersion wrong = Label.Versions[1];
            Label.Versions[1] = wrong with { Value = new LabelValue(Bytes("harmless"), []) };
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice"));
            AssertDishonest(_alice.ProcessUpdateResponse(request, _network.Send(request)));

            // The client asks again, and gets the truth this time.
            Label.Versions[1] = wrong;
            Assert.Equal(Bytes("wrong key"), Assert.Single(_network.Update(_alice, "alice").Versions).Value);
        }

        [Fact]
        public void UpdateOfTheOwner_ThatIsNotStored_IsNoticed()
        {
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice", Bytes("key 2")));
            TransparencyLog fork = Fork();
            byte[] answer = Value(fork.AnswerOwner(request));
            Assert.True(_network.Restart(_alice).ProcessUpdateResponse(request, answer).IsSuccess);

            // The log signs a tree without the new version.
            StoredVersion version = fork.GetOrCreateLabel("alice").Versions[1];
            _network.Log.Data.Append(Timestamp(), _honestTree);
            Label.Versions.Add(version);
            TransparencyRequest retry = Value(TransparencyRequest.Import(new TransparencyRequest(TransparencyRequestType.Update, request.Last, "alice") { GreatestVersion = 0 }.Export()));
            UpdateResponse hidden = UpdateResponse.Read(new(_network.Send(retry)), _alice.Configuration);
            answer = Lucinda.KeyTransparency.Internal.WireWriter.Write(writer => (hidden with { Values = [] }).Write(writer, _alice.Configuration));
            AssertDishonest(_alice.ProcessUpdateResponse(request, answer));
        }

        [Fact]
        public void Fork_IsNoticedByEveryoneWhoSeesBothSides()
        {
            _network.Search(_bob, "alice");
            TransparencyLog fork = Fork();
            Value(fork.Publish([new("alice", Bytes("wrong key"))]));
            Value(_network.Log.Publish([new("carol", Bytes("key"))]));

            TransparencyRequest request = Value(_bob.CreateSearchRequest("alice"));
            Assert.Equal(Bytes("wrong key"), Value(_network.Restart(_bob).ProcessSearchResponse(request, Value(fork.Answer(request)))).Value);
            Assert.Equal(Bytes("key"), Value(_bob.ProcessSearchResponse(request, _network.Send(request))).Value);

            // Now Bob has seen one side, and the other one cannot prove that it continues it.
            Value(fork.Refresh());
            request = Value(_bob.CreateSearchRequest("alice"));
            AssertDishonest(_bob.ProcessSearchResponse(request, Value(fork.Answer(request))));
        }

        /// <summary>The contact does not even have to monitor: it remembers the value of the version.</summary>
        [Fact]
        public void WrongKey_ThatIsReplacedLater_IsNoticedByTheNextSearch()
        {
            // The entry with the right value is above the one with the wrong value, which no search sees anymore.
            Assert.Equal(4ul, _network.Log.Size - 1);
            _network.Log.GetOrCreateLabel("alice");
            Wait(1);
            PublishWrongKey();
            Assert.Equal(6ul, _network.Log.Size - 1);
            _network.Search(_bob, "alice");
            StoredVersion wrong = Label.Versions[1];
            byte[] opening = RandomNumberGenerator.GetBytes(16);
            LabelValue value = new(Bytes("key 2"), []);
            StoredVersion right = wrong with { Position = 7, Opening = opening, Value = value, Commitment = value.Commit(_network.Log.Configuration, opening, "alice", 1) };
            _network.Log.Data.Append(Timestamp(), PrefixTree.Insert(_honestTree, new PrefixLeaf(right.Key, right.Commitment)));
            Label.Versions[1] = right;

            CryptoResult<TransparencySearchResult> result = _network.TrySearch(_bob, "alice");
            AssertDishonest(result);
            Assert.Contains("another value", result.Error, StringComparison.Ordinal);

            // Somebody who has not seen the wrong key cannot notice anything.
            Assert.Equal(Bytes("key 2"), _network.Search(_network.CreateClient(), "alice").Value);
        }

        [Fact]
        public void NewVersion_BeforeTheCheckedEntries_IsNoticed()
        {
            PublishWrongKey();
            StoredVersion wrong = Label.Versions[1];
            HideVersion();
            Wait(30, _honestTree);
            Assert.True(_network.MonitorOwned(_alice, "alice"));

            // The log tells Alice later what she should have known before.
            Label.Versions.Add(wrong);
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice"));
            CryptoResult<TransparencyUpdateResult> result = _alice.ProcessUpdateResponse(request, _network.Send(request));
            AssertDishonest(result);
            Assert.Contains("older than the versions", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void SmallerLog_IsRejected()
        {
            TransparencyClient carol = _network.CreateClient();
            byte[] old = _network.Send(Value(carol.CreateSearchRequest("alice")));
            Wait(3);
            _network.Search(_bob, "alice");
            CryptoResult<TransparencySearchResult> result = _bob.ProcessSearchResponse(Value(_bob.CreateSearchRequest("alice")), old);
            AssertDishonest(result);
            Assert.Contains("smaller", result.Error, StringComparison.Ordinal);
        }

        /// <summary>The client computes some commitments itself. The draft demands that the log does not send them.</summary>
        [Fact]
        public void SuperfluousCommitments_AreRejected()
        {
            TransparencyRequest request = Value(_bob.CreateSearchRequest("alice"));
            SearchResponse found = SearchResponse.Read(new(_network.Send(request)), _bob.Configuration, hasVersion: true);
            Assert.Null(found.BinaryLadder[0].Commitment);
            found.BinaryLadder[0] = new BinaryLadderStep(found.BinaryLadder[0].Proof, new byte[32]);
            AssertDishonest(_bob.ProcessSearchResponse(request, Lucinda.KeyTransparency.Internal.WireWriter.Write(writer => found.Write(writer, _bob.Configuration))));

            request = Value(_alice.CreateUpdateRequest("alice", Bytes("key 2")));
            UpdateResponse updated = UpdateResponse.Read(new(_network.Send(request)), _alice.Configuration);
            Assert.All(updated.BinaryLadder, step => Assert.Null(step.Commitment));
            updated.BinaryLadder[0] = new BinaryLadderStep(updated.BinaryLadder[0].Proof, new byte[32]);
            AssertDishonest(_alice.ProcessUpdateResponse(request, Lucinda.KeyTransparency.Internal.WireWriter.Write(writer => updated.Write(writer, _alice.Configuration))));
        }

        /// <summary>
        /// The answer to a search for version 1 also has the commitment to version 2, which the proof does not need. Somebody between the client and the log can change it. The client must not
        /// remember it, because it would otherwise take the honest log for dishonest later.
        /// </summary>
        [Fact]
        public void CommitmentsThatAreNotProven_AreForgotten()
        {
            Wait(30);
            _network.Update(_alice, "alice", "key 2");
            _network.Update(_alice, "alice", "key 3");
            TransparencyRequest request = Value(_bob.CreateSearchRequest("alice", 1));
            SearchResponse answer = SearchResponse.Read(new(_network.Send(request)), _bob.Configuration, hasVersion: false);
            Assert.Equal([0u, 1u, 3u, 2u], BinaryLadder.GetVersions(1));
            Assert.Equal(Label.Versions[2].Commitment, answer.BinaryLadder[3].Commitment);
            answer.BinaryLadder[3] = new BinaryLadderStep(answer.BinaryLadder[3].Proof, new byte[32]);
            TransparencySearchResult result = Value(
                _bob.ProcessSearchResponse(request, Lucinda.KeyTransparency.Internal.WireWriter.Write(writer => answer.Write(writer, _bob.Configuration))));
            Assert.Equal(Bytes("key 2"), result.Value);
            Assert.True(result.RequiresMonitoring);

            Assert.Equal(Bytes("key 3"), _network.Search(_bob, "alice").Value);
            Wait(30);
            Assert.False(_network.Monitor(_bob, "alice"));
        }

        /// <summary>Section 8.3: the versions of earlier entries cannot be greater.</summary>
        [Theory]
        [InlineData("earlier entry", "1 2")]
        [InlineData("does not prove", "0 0 0 0 0 0 0 0 0")]
        public void OwnerInit_WithImpossibleVersions_IsRejected(string message, string greatestVersions)
        {
            uint[] versions = [.. greatestVersions.Split(' ').Select(item => uint.Parse(item, CultureInfo.InvariantCulture))];
            _network.Update(_alice, "alice", "key 2", "key 3");
            Wait(30);
            _network.UpdateDistinguished(_bob);
            TransparencyRequest request = Value(_bob.CreateOwnerInitRequest("alice", _bob.DistinguishedPositions[^1]));
            OwnerInitResponse answer = OwnerInitResponse.Read(new(_network.Send(request)), _bob.Configuration);
            uint[] ladder = [.. versions.Distinct().SelectMany(BinaryLadder.GetVersions).Distinct().OrderBy(item => item)];
            OwnerInitResponse changed = answer with { GreatestVersions = versions, BinaryLadder = Label.GetSteps(ladder, _ => true) };
            CryptoResult<long> result = _bob.ProcessOwnerInitResponse(request, Lucinda.KeyTransparency.Internal.WireWriter.Write(changed.Write));
            AssertDishonest(result);
            Assert.Contains(message, result.Error, StringComparison.Ordinal);
        }

        /// <summary>Alice and Bob each see only one side of a fork. They cannot notice it without each other.</summary>
        [Fact]
        public void Fork_IsNoticedWhenUsersCompareTheLog()
        {
            TransparencyNetwork other = new(_network);
            Value(other.Log.Publish([new("alice", Bytes("wrong key"))]));
            for (int day = 0; day < 15; day++)
            {
                foreach (TransparencyNetwork side in (TransparencyNetwork[])[_network, other])
                {
                    side.Now += TimeSpan.FromHours(25);
                    Value(side.Log.Refresh());
                }

                _network.UpdateDistinguished(_alice);
                if (day < 12)
                {
                    other.UpdateDistinguished(_bob);
                }

                if (day is > 1 and < 5)
                {
                    // Both still know the entries from before the fork, and disagree about the newer ones.
                    Assert.Contains(0ul, _alice.DistinguishedPositions);
                    Assert.Contains(0ul, _bob.DistinguishedPositions);
                    AssertDishonest(_alice.CompareDistinguishedHead(_bob.ExportDistinguishedHead()));
                }
            }

            Assert.Equal(CryptoErrorCode.AuthenticationFailed, _alice.CompareDistinguishedHead(_bob.ExportDistinguishedHead()).ErrorCode);
            Assert.Equal(CryptoErrorCode.AuthenticationFailed, _bob.CompareDistinguishedHead(_alice.ExportDistinguishedHead()).ErrorCode);

            // Carol sees the same side as Alice, and has not been online as recently.
            TransparencyClient carol = _network.CreateClient();
            _network.UpdateDistinguished(carol);
            Assert.Equal(10, Value(_alice.CompareDistinguishedHead(carol.ExportDistinguishedHead())));
            for (int day = 0; day < 4; day++)
            {
                _network.Now += TimeSpan.FromHours(25);
                Value(_network.Log.Refresh());
            }

            _network.UpdateDistinguished(_alice);
            int common = Value(_alice.CompareDistinguishedHead(carol.ExportDistinguishedHead()));
            Assert.Equal(common, Value(carol.CompareDistinguishedHead(_alice.ExportDistinguishedHead())));
            Assert.InRange(common, 1, 9);
            Assert.Equal(CryptoErrorCode.General, _network.CreateClient().CompareDistinguishedHead(carol.ExportDistinguishedHead()).ErrorCode);
        }

        [Fact]
        public void TimestampsInTheWrongOrder_AreNoticed()
        {
            _network.Now += TimeSpan.FromHours(2);
            ulong later = Timestamp();
            _network.Now -= TimeSpan.FromHours(2);
            _network.Search(_bob, "alice");
            _network.Log.Data.Append(later, _honestTree);
            _network.Log.Data.Append(Timestamp(), _honestTree);
            AssertDishonest(_network.TrySearch(_bob, "alice"));
        }

        private static void AssertDishonest<T>(CryptoResult<T> result)
        {
            Assert.True(result.IsFailure);
            Assert.True(result.ErrorCode == CryptoErrorCode.AuthenticationFailed, $"{result.ErrorCode}: {result.Error}");
        }

        private CryptoResult<bool> MonitorOwned()
        {
            TransparencyRequest request = Value(_alice.CreateOwnerMonitorRequest("alice"));
            return _alice.ProcessOwnerMonitorResponse(request, _network.Send(request));
        }

        private void PublishWrongKey()
        {
            Value(_network.Log.Publish([new("alice", Bytes("wrong key"))]));
        }

        /// <summary>Lets the log claim that the newest version does not exist, although its tree contains it.</summary>
        private void HideVersion()
        {
            Label.Versions.RemoveAt(Label.Versions.Count - 1);
        }

        private ulong Timestamp()
        {
            return (ulong)_network.Now.ToUnixTimeMilliseconds();
        }

        /// <summary>Adds an entry every hour.</summary>
        private void Wait(int hours, PrefixNode? tree = null)
        {
            for (; hours > 0; hours--)
            {
                _network.Now += TimeSpan.FromHours(1);
                if (tree == null)
                {
                    Value(_network.Log.Refresh());
                }
                else
                {
                    _network.Log.Data.Append(Timestamp(), tree);
                }
            }
        }

        /// <summary>Returns a second log with the same keys and entries.</summary>
        private TransparencyLog Fork()
        {
            return Value(TransparencyLog.Import(
                _network.Log.ExportKeys(), Enumerable.Range(0, (int)_network.Log.Size).Select(item => _network.Log.ExportEntry((ulong)item)), () => _network.Now));
        }
    }
}
