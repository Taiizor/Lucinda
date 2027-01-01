// <copyright file="ThirdPartyTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;
using System.Security.Cryptography;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>Logs with an auditor, or with a manager that needs the authorization of the service operator.</summary>
    public class ThirdPartyTests
    {
        [Theory]
        [InlineData(TransparencyCipherSuite.P256)]
        [InlineData(TransparencyCipherSuite.Ed25519)]
        public void AuditedLog_NeedsARecentSignatureOfTheAuditor(TransparencyCipherSuite suite)
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { CipherSuite = suite }, TransparencyDeploymentMode.ThirdPartyAuditing);
            Value(network.Log.Refresh());
            Value(network.Log.Publish([new("alice", Bytes("key 1"))]));
            TransparencyClient bob = network.CreateClient();
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.Answer(Value(bob.CreateSearchRequest("alice"))).ErrorCode);

            network.Audit();
            TransparencySearchResult result = network.Search(bob, "alice");
            Assert.Equal(Bytes("key 1"), result.Value);
            Assert.False(result.RequiresMonitoring);

            // The auditor may be one hour behind.
            network.Now += TimeSpan.FromHours(1);
            Value(network.Log.Publish([new("alice", Bytes("key 2"))]));
            Assert.Equal(Bytes("key 2"), network.Search(network.Restart(bob), "alice").Value);
            network.Now += TimeSpan.FromMilliseconds(1);
            Value(network.Log.Refresh());
            Assert.Equal(CryptoErrorCode.General, network.TrySearch(bob, "alice").ErrorCode);
            network.Audit();
            Assert.Equal(Bytes("key 2"), network.Search(bob, "alice").Value);
        }

        [Fact]
        public void SignatureOfAnotherAuditor_IsRejected()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyAuditing);
            Value(network.Log.Publish([new("alice", Bytes("key"))]));
            network.Audit();
            using AsymmetricKeyPair other = Value(TransparencyAuditor.GenerateKeyPair(TransparencyCipherSuite.P256));
            TransparencyAuditor auditor = Value(TransparencyAuditor.Import(network.Log.Configuration, other.PrivateKey, network.Auditor.Export(), () => network.Now));
            byte[] head = Value(auditor.SignTreeHead());
            AssertDishonest(network.Log.SetAuditorTreeHead(head));

            TransparencyClient bob = network.CreateClient();
            TransparencyRequest request = Value(bob.CreateSearchRequest("alice"));
            AuditorTreeHead honest = ReadHead(Value(network.Auditor.SignTreeHead()));
            foreach ((AuditorTreeHead changed, string message) in ((AuditorTreeHead, string)[])
            [
                (ReadHead(head), "signature of the auditor"),
                (new AuditorTreeHead(honest.Timestamp, 1, honest.Signature), "signature of the auditor"),
                (new AuditorTreeHead(honest.Timestamp, 0, honest.Signature), "something else"),
                (new AuditorTreeHead(honest.Timestamp, 3, honest.Signature), "something else"),
                (new AuditorTreeHead(honest.Timestamp + 1, honest.Size, honest.Signature), "something else"),
                (new AuditorTreeHead(honest.Timestamp - 1, honest.Size, honest.Signature), "signature of the auditor"),
            ])
            {
                SearchResponse answer = SearchResponse.Read(new(network.Send(request)), bob.Configuration, hasVersion: true);
                answer = answer with { Head = new FullTreeHead(answer.Head.Head, changed) };
                CryptoResult<TransparencySearchResult> result = bob.ProcessSearchResponse(request, WireWriter.Write(writer => answer.Write(writer, bob.Configuration)));
                AssertDishonest(result);
                if (changed.Size != 1)
                {
                    Assert.Contains(message, result.Error, StringComparison.Ordinal);
                }
            }

            Assert.True(network.TrySearch(bob, "alice").IsSuccess);

            static AuditorTreeHead ReadHead(byte[] data)
            {
                return AuditorTreeHead.Read(new WireReader(data));
            }
        }

        /// <summary>The auditor computes the same roots as the log for any change that is allowed, and rejects all others.</summary>
        [Fact]
        public void Auditor_AcceptsEveryHonestChange()
        {
            Random random = new(5);
            TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.FromMilliseconds(50) }, TransparencyDeploymentMode.ThirdPartyAuditing);
            TransparencyAuditor auditor = network.Auditor;
            LogModel log = new(random);
            int removals = 0;
            int moves = 0;
            for (int i = 0; i < 400; i++)
            {
                AuditorUpdate update = log.Change(random.Next(30), random.Next(4), random.Next(4), onlyPublished: true);
                removals += update.Removed.Length;
                moves += update.Moved.Length;
                Value(auditor.Process(WireWriter.Write(update.Write)));
                Assert.Equal(log.Root, Root(auditor));
                if (i % 50 == 0)
                {
                    auditor = Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, auditor.Export(), () => network.Now));
                }
            }

            Assert.InRange(removals, 100, 1200);
            Assert.InRange(moves, 50, 1200);
        }

        [Fact]
        public void Auditor_RejectsDishonestChanges()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyAuditing);
            Value(network.Log.Publish([new("alice", Bytes("key")), new("bob", Bytes("key")), new("carol", Bytes("key")), new("dave", Bytes("key"))]));
            network.Now += TimeSpan.FromHours(50);
            Value(network.Log.Refresh());
            Value(network.Log.Refresh());

            // This is entry 4. Entry 3 above it has the same time, so that it is not distinguished yet.
            Value(network.Log.Publish([new("alice", Bytes("key 2")), new("erin", Bytes("key"))]));
            network.Audit();
            TransparencyAuditor auditor = network.Auditor;
            byte[] state = auditor.Export();
            PrefixNode tree = network.Log.Data.CurrentPrefixTree!;
            PrefixLeaf[] old = network.Log.Data.GetAddedLeaves(1);
            PrefixLeaf[] recent = network.Log.Data.GetAddedLeaves(4);
            PrefixLeaf added = new(RandomNumberGenerator.GetBytes(32), new byte[32]);
            PrefixLeaf another = new(RandomNumberGenerator.GetBytes(32), new byte[32]);
            PrefixLeaf replaced = new(old[0].VrfOutput, new byte[32]);
            ulong now = (ulong)network.Now.ToUnixTimeMilliseconds();

            AssertRejected("order", Create(now - 1, [added], [], []));
            AssertRejected("order", Create(now, [.. Enumerable.Reverse(Sort(added, another))], [], []));
            AssertRejected("order", Create(now, [added, added], [], []));
            AssertRejected("moves it", Create(now, [], [old[0]], [old[0]]));
            AssertRejected("does not fit", Create(now, [replaced], [], [])); // The log changes a value without saying it.
            AssertRejected("does not fit", Create(now, [], [added], [])); // It removes something that does not exist.
            AssertRejected("does not continue", Create(now, [], [replaced], [])); // It hides what it removes.
            AssertRejected("does not continue", Create(now, [added], [], []) with { Proof = PrefixTree.Prove(PrefixTree.Insert(tree, another), [added.VrfOutput]) });
            AssertRejected("could not see", Create(now, [], [recent[0]], []));
            Assert.True(Process(state, Create(now, [replaced], [old[0]], [])).IsSuccess);
            Assert.True(Process(state, Create(now, [added], [], [])).IsSuccess);

            // After a day there is a distinguished entry with the recent version, and then it may disappear.
            ulong later = now + (ulong)TimeSpan.FromDays(1).TotalMilliseconds;
            network.Now += TimeSpan.FromDays(1);
            AssertRejected("could not see", Create(later - 1, [], [recent[0]], []));
            TransparencyAuditor other = Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, state, () => network.Now));
            Value(other.Process(WireWriter.Write(Create(later, [], [], []).Write)));
            Assert.True(other.Process(WireWriter.Write(Create(later, [], [recent[0]], []).Write)).IsSuccess);
            Assert.Equal(state, auditor.Export());

            AuditorUpdate Create(ulong timestamp, PrefixLeaf[] addedLeaves, PrefixLeaf[] removedLeaves, PrefixLeaf[] movedLeaves)
            {
                return new AuditorUpdate(
                    timestamp, addedLeaves, removedLeaves, movedLeaves, PrefixTree.Prove(tree, [.. addedLeaves.Concat(removedLeaves).Concat(movedLeaves).Select(leaf => leaf.VrfOutput)]));
            }

            void AssertRejected(string message, AuditorUpdate update)
            {
                CryptoResult<ulong> result = auditor.Process(WireWriter.Write(update.Write));
                AssertDishonest(result);
                Assert.Contains(message, result.Error, StringComparison.Ordinal);
            }

            CryptoResult<ulong> Process(byte[] data, AuditorUpdate update)
            {
                return Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, data, () => network.Now)).Process(WireWriter.Write(update.Write));
            }
        }

        [Theory]
        [InlineData(TransparencyCipherSuite.P256)]
        [InlineData(TransparencyCipherSuite.Ed25519)]
        public void Manager_CannotAddValuesWithoutTheServiceOperator(TransparencyCipherSuite suite)
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { CipherSuite = suite }, TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            network.Own(alice, "alice");
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.Publish([new("alice", Bytes("wrong key"))]).ErrorCode);
            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice", Bytes("key 1")));
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.AnswerOwner(request).ErrorCode);

            byte[] authorized = Value(network.Operator.Authorize(request, _ => { }));
            byte[] changed = [.. authorized];
            changed[^30] ^= 1;
            AssertDishonest(network.Log.AnswerAuthorized(changed));
            Value(alice.ProcessUpdateResponse(request, Value(network.Log.AnswerAuthorized(authorized))));
            TransparencySearchResult result = network.Search(bob, "alice");
            Assert.Equal(Bytes("key 1"), result.Value);
            Assert.False(result.RequiresMonitoring);

            // The manager cannot use a signature again, neither for the same version nor for another one.
            ulong size = network.Log.Size;
            Value(network.Log.AnswerAuthorized(authorized));
            ManagerUpdateRequest used = ManagerUpdateRequest.Read(new WireReader(authorized), network.Log.Configuration) with { GreatestVersion = 0 };
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.AnswerAuthorized(WireWriter.Write(writer => used.Write(writer, network.Log.Configuration))).ErrorCode);
            used = used with { SignedVersion = 1 };
            AssertDishonest(network.Log.AnswerAuthorized(WireWriter.Write(writer => used.Write(writer, network.Log.Configuration))));
            Assert.Equal(size, network.Log.Size);

            // Even a manager that ignores the rules cannot convince users.
            byte[] opening = RandomNumberGenerator.GetBytes(16);
            LabelValue wrong = new(Bytes("wrong key"), SignWithAnotherKey());
            Lucinda.KeyTransparency.Server.LabelData label = network.Log.GetOrCreateLabel("alice");
            (byte[] proof, byte[] key) = label.Evaluate(1);
            byte[] commitment = wrong.Commit(network.Log.Configuration, opening, "alice", 1);
            label.Add(new(network.Log.Size, proof, key, commitment, opening, wrong));
            network.Log.Data.Append((ulong)network.Now.ToUnixTimeMilliseconds(), PrefixTree.Insert(network.Log.Data.CurrentPrefixTree, new PrefixLeaf(key, commitment)));
            CryptoResult<TransparencySearchResult> search = network.TrySearch(bob, "alice");
            AssertDishonest(search);
            Assert.Contains("not authorized", search.Error, StringComparison.Ordinal);
            request = Value(alice.CreateUpdateRequest("alice"));
            CryptoResult<TransparencyUpdateResult> update = alice.ProcessUpdateResponse(request, network.Send(request));
            AssertDishonest(update);
            Assert.Contains("not authorized", update.Error, StringComparison.Ordinal);

            byte[] SignWithAnotherKey()
            {
                using AsymmetricKeyPair pair = Value(TransparencyServiceOperator.GenerateKeyPair(suite));
                Assert.Throws<ArgumentException>(() => new TransparencyServiceOperator(network.Log.Configuration, pair.PrivateKey));
                Assert.Equal(CryptoErrorCode.InvalidArgument, TransparencyServiceOperator.Import(network.Log.Configuration, pair.PrivateKey, network.Operator.Export()).ErrorCode);
                return network.Log.Configuration.Algorithms.Signature.Sign(pair.PrivateKey, LabelValue.GetSignedData(network.Log.Configuration, "alice", 1, Bytes("wrong key")));
            }
        }

        /// <summary>Section 15.1: users trust that the service operator never signs two values for the same version.</summary>
        [Fact]
        public void ServiceOperator_NeverSignsAVersionTwice()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");

            // The log cannot be reached. Repeating the request wastes no versions, also after a restart.
            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice", Bytes("key 1"), Bytes("key 2")));
            for (int i = 0; i < 3; i++)
            {
                ManagerUpdateRequest repeated = Authorize(request);
                Assert.Equal(0u, repeated.SignedVersion);
                Assert.Equal([Bytes("key 1"), Bytes("key 2")], repeated.Values.Select(value => value.Value));
                network.RestartLog();
            }

            // Another value for these versions is refused. After the log has stored the first ones, the user learns about them, and can go on.
            TransparencyRequest other = Value(alice.CreateUpdateRequest("alice", Bytes("key 3")));
            Assert.Equal(CryptoErrorCode.General, network.Operator.Authorize(other, _ => { }).ErrorCode);
            byte[] pending = Value(network.Operator.AuthorizePending("alice"));
            Assert.Equal(CryptoErrorCode.General, network.Operator.Authorize(other, _ => { }).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidFormat, network.Operator.Confirm(pending, [1, 2, 3], _ => { }).ErrorCode);
            byte[] answer = Value(network.Log.AnswerAuthorized(pending));
            Value(network.Log.AnswerAuthorized(pending));
            Assert.Equal(1u, network.Log.GetOrCreateLabel("alice").GreatestVersion);

            // When the confirmation is not stored, the values stay pending.
            Assert.Equal(CryptoErrorCode.StorageFailed, network.Operator.Confirm(pending, answer, _ => throw new IOException("The disk is full.")).ErrorCode);
            byte[] state = network.Operator.Export();
            Assert.Equal(pending, Value(network.Operator.AuthorizePending("alice")));
            byte[]? stored = null;
            Assert.True(Value(network.Operator.Confirm(pending, answer, data => stored = data)));
            Assert.Equal(network.Operator.Export(), stored);
            Assert.NotEqual(state, stored);
            Assert.True(Value(network.Operator.Confirm(pending, answer, _ => Assert.Fail("Nothing has changed."))));
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.AuthorizePending("alice").ErrorCode);
            TransparencyUpdateResult update = network.Update(alice, "alice", "key 3");
            Assert.False(update.IsOwnUpdate);
            Assert.Equal([Bytes("key 1"), Bytes("key 2")], update.Versions.Select(version => version.Value));
            update = network.Update(alice, "alice", "key 3");
            Assert.True(update.IsOwnUpdate);
            Assert.Equal(2u, Assert.Single(update.Versions).Version);

            // What is not pending does not have to be stored any more.
            Assert.InRange(network.Operator.Export().Length, 40, 60);

            // A device that does not know the newest version gets to know it, and costs no versions.
            TransparencyClient otherDevice = network.CreateClient();
            network.Own(otherDevice, "alice");
            network.Update(alice, "alice", "key 4");
            Assert.Equal([2, 1, 1], Enumerable.Range(0, 3).Select(_ => network.Update(otherDevice, "alice", "key 5").Versions.Count));
            update = network.Update(otherDevice, "alice", "key 5");
            Assert.Equal((true, 4u), (update.IsOwnUpdate, Assert.Single(update.Versions).Version));

            // A late confirmation of earlier values says nothing about the ones that are pending now.
            TransparencyRequest next = Value(otherDevice.CreateUpdateRequest("alice", Bytes("key 6")));
            Value(network.Operator.Authorize(next, _ => { }));
            Assert.False(Value(network.Operator.Confirm(pending, answer, _ => { })));
            Assert.Equal(5u, Authorize(next).SignedVersion);

            ManagerUpdateRequest Authorize(TransparencyRequest item)
            {
                return ManagerUpdateRequest.Read(new WireReader(Value(network.Operator.Authorize(item, _ => { }))), network.Log.Configuration);
            }
        }

        /// <summary>Everything that the log would refuse is refused before it gets a version. Otherwise nobody could ever change the label again, and replace a stolen key.</summary>
        [Fact]
        public void ServiceOperator_RefusesWhatTheLogWouldRefuse()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key 1");
            byte[][] tooMany = [.. Enumerable.Repeat(Bytes("x"), 101)];
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", tooMany)), _ => { }).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", new byte[65537])), _ => { }).ErrorCode);
            foreach (uint version in (uint[])[1, 100, uint.MaxValue])
            {
                TransparencyRequest invented = new(TransparencyRequestType.Update, null, "alice") { GreatestVersion = version, Values = [Bytes("x")] };
                Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(invented, _ => { }).ErrorCode);
            }

            Assert.Equal(1u, Assert.Single(network.Update(alice, "alice", "key 2").Versions).Version);
        }

        /// <summary>
        /// A thief has the session of Alice, and claims to know everything that the service operator has signed. This must neither waste versions that the log then has to skip, nor make the service
        /// operator forget what it has signed.
        /// </summary>
        [Fact]
        public void Thief_CannotLockTheLabel()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "stolen key");
            for (uint claimed = 0; claimed < 1000; claimed += 100)
            {
                TransparencyRequest forged = new(TransparencyRequestType.Update, null, "alice") { GreatestVersion = claimed, Values = [.. Enumerable.Repeat(Bytes("x"), 100)] };
                CryptoResult<byte[]> authorized = network.Operator.Authorize(forged, _ => { });
                Assert.Equal(claimed == 0 ? CryptoErrorCode.None : claimed == 100 ? CryptoErrorCode.General : CryptoErrorCode.InvalidArgument, authorized.ErrorCode);
            }

            // Everything that was signed is stored now, and Alice can replace her key.
            Assert.Equal(100, network.Update(alice, "alice", "new key").Versions.Count);
            TransparencyUpdateResult update = network.Update(alice, "alice", "new key");
            Assert.Equal((true, 101u), (update.IsOwnUpdate, Assert.Single(update.Versions).Version));
        }

        /// <summary>The service operator has confirmed values that the log does not have. Alice can change her key nevertheless.</summary>
        [Theory]
        [InlineData(1, 100)]
        [InlineData(7, 100)]
        [InlineData(13, 100)]
        [InlineData(1, 3)]
        public void LostVersions_DoNotLockTheLabel(int times, int count)
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "stolen key");
            for (int i = 0; i < times; i++)
            {
                network.LoseVersions("alice", count);
            }

            TransparencyUpdateResult update;
            int requests = 0;
            do
            {
                update = network.Update(alice, "alice", "new key");
                Assert.InRange(++requests, 1, 30);
            }
            while (!update.IsOwnUpdate);

            Assert.Equal((uint)(1 + (times * count)), Assert.Single(update.Versions).Version);
            TransparencySearchResult found = network.Search(bob, "alice");
            Assert.Equal(Bytes("new key"), found.Value);
            Assert.Equal(Assert.Single(update.Versions).Version, found.Version);
            Assert.True(network.MonitorOwned(alice, "alice"));
            network.RestartLog();
            Assert.Equal(found.Version, network.Search(network.CreateClient(), "alice").Version);
        }

        /// <summary>The log computes two proofs for every version that it skips, so one request cannot demand any number of them.</summary>
        [Fact]
        public void LostVersions_AreSkippedInSteps()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            for (int i = 0; i < 12; i++)
            {
                network.LoseVersions("alice", 100);
            }

            TransparencyRequest request = new(TransparencyRequestType.Update, null, "alice") { Values = [Bytes("key")] };
            Value(network.Operator.Authorize(request, _ => { }, skipLostVersions: true));
            byte[] authorized = Value(network.Operator.AuthorizePending("alice"));
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Log.AnswerAuthorized(authorized).ErrorCode);
            Assert.Equal(1000, network.Log.GetOrCreateLabel("alice").Versions.Count);
            Value(network.Log.AnswerAuthorized(authorized));
            Assert.Equal(1201, network.Log.GetOrCreateLabel("alice").Versions.Count);
        }

        /// <summary>The same, and the answer of the log to the next values got lost as well. The service operator then repeats an authorization that the log cannot continue.</summary>
        [Fact]
        public void LostVersions_DoNotLockPendingValues()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key 0");
            network.LoseVersions("alice", 3);
            Value(network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", Bytes("key 4"))), _ => { }, skipLostVersions: true));
            TransparencyVersion version = Assert.Single(network.Update(alice, "alice", "key 5").Versions);
            Assert.Equal((4u, "key 4"), (version.Version, System.Text.Encoding.UTF8.GetString(version.Value)));
            Assert.True(network.Update(alice, "alice", "key 5").IsOwnUpdate);
        }

        /// <summary>Nothing is signed before it is stored. Otherwise the service operator could sign another value after a restart.</summary>
        [Fact]
        public void ServiceOperator_SignsNothingThatItCannotStore()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            byte[] state = network.Operator.Export();
            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice", Bytes("key")));
            Assert.Equal(CryptoErrorCode.StorageFailed, network.Operator.Authorize(request, _ => throw new IOException("The disk is full.")).ErrorCode);
            Assert.Equal(state, network.Operator.Export());
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.AuthorizePending("alice").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(request, null!).ErrorCode);

            // The state that is stored contains the values already. No other request can come in between.
            byte[] stored = [];
            byte[] authorized = Value(network.Operator.Authorize(request, data => stored = data));
            TransparencyServiceOperator restarted = Value(TransparencyServiceOperator.Import(network.Log.Configuration, network.ThirdPartyKey, stored));
            Assert.Equal(
                ManagerUpdateRequest.Read(new WireReader(authorized), network.Log.Configuration).Values[0].Signature,
                ManagerUpdateRequest.Read(new WireReader(Value(restarted.AuthorizePending("alice"))), network.Log.Configuration).Values[0].Signature);
            Assert.Equal(CryptoErrorCode.General, restarted.Authorize(Value(alice.CreateUpdateRequest("alice", Bytes("other key"))), _ => { }).ErrorCode);
        }

        /// <summary>An entry from the future stays the newest one until then. Nobody could use the log any more, and it cannot be removed.</summary>
        [Fact]
        public void WrongClock_IsNoticedBeforeTheLogIsUseless()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyAuditing);
            network.Audit();
            DateTimeOffset now = network.Now;
            network.Now += TimeSpan.FromDays(365);
            Value(network.Log.Refresh());
            byte[] update = Value(network.Log.ExportAuditorUpdate(1));
            network.Now = now;
            Assert.Equal(CryptoErrorCode.General, network.Auditor.Process(update).ErrorCode);
            Assert.Equal(1ul, network.Auditor.Size);
            Assert.Equal(CryptoErrorCode.General, network.Log.Refresh().ErrorCode);
            Assert.Equal(CryptoErrorCode.General, network.Log.Publish([new("alice", Bytes("key"))]).ErrorCode);
            Assert.Equal(2ul, network.Log.Size);

            // Small differences are normal.
            network.Now = now + TimeSpan.FromDays(365) - network.Log.Configuration.MaximumAhead;
            Value(network.Auditor.Process(update));
            Value(network.Log.Refresh());
        }

        /// <summary>The auditor does not run for two hours. This is annoying, but no attack, and the owner keeps what is known.</summary>
        [Fact]
        public void LateAuditor_IsNoDishonestLog()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyAuditing);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key");
            byte[] state = alice.Export();
            network.Now += TimeSpan.FromHours(2);
            Value(network.Log.Refresh());
            TransparencyRequest request = Value(alice.CreateOwnerMonitorRequest("alice"));
            Assert.Equal(CryptoErrorCode.General, alice.ProcessOwnerMonitorResponse(request, network.Send(request)).ErrorCode);
            Assert.Equal(CryptoErrorCode.General, network.TrySearch(alice, "alice").ErrorCode);
            Assert.Equal(state, alice.Export());
            network.Audit();
            Assert.True(network.MonitorOwned(alice, "alice"));
        }

        private static void AssertDishonest<T>(CryptoResult<T> result)
        {
            Assert.True(result.IsFailure);
            Assert.True(result.ErrorCode == CryptoErrorCode.AuthenticationFailed, $"{result.ErrorCode}: {result.Error}");
        }

        private static PrefixLeaf[] Sort(params PrefixLeaf[] leaves)
        {
            return [.. leaves.OrderBy(leaf => Convert.ToHexString(leaf.VrfOutput), StringComparer.Ordinal)];
        }

        private static string Root(TransparencyAuditor auditor)
        {
            // The signature contains the root, but the state is easier to read: the version, the hash of the configuration, and the marker come first.
            WireReader reader = new(auditor.Export()[34..]);
            return Convert.ToHexString(RetainedTree.Read(reader).Root);
        }

        /// <summary>A log that also removes and replaces versions, which the draft allows after a while.</summary>
        private sealed class LogModel(Random random)
        {
            private readonly Lucinda.KeyTransparency.Server.LogData _data = new();
            private readonly List<(PrefixLeaf Leaf, ulong Position)> _leaves = [];
            private ulong _time = 1000;

            public string Root => Convert.ToHexString(LogTree.ComputeRoot(_data.Size, _data.Tree.GetFullSubtreeValues(_data.Size)));

            public AuditorUpdate Change(int elapsed, int additions, int removals, bool onlyPublished)
            {
                _time += (ulong)elapsed;
                PrefixNode? before = _data.CurrentPrefixTree;

                // The rightmost entry that is distinguished as soon as the new entry exists.
                TestLog model = new(50);
                for (ulong i = 0; i < _data.Size; i++)
                {
                    model.Data.Append(_data.GetEntry(i).Timestamp, null);
                }

                model.Data.Append(_time, null);
                CombinedTree tree = model.Prove(null);
                ulong? published = Enumerable.Range(0, (int)_data.Size).Select(item => (ulong?)item).LastOrDefault(item => tree.IsDistinguished(item!.Value));

                List<(PrefixLeaf Leaf, ulong Position)> removable = _leaves.FindAll(item => !onlyPublished || item.Position <= published);
                List<PrefixLeaf> removed = [.. removable.OrderBy(_ => random.Next()).Take(removals).Select(item => item.Leaf)];
                List<PrefixLeaf> added = [.. Enumerable.Range(0, additions).Select(_ => new PrefixLeaf(RandomBytes(), RandomBytes()))];
                if (removed.Count > 0 && random.Next(3) == 0)
                {
                    added.Add(new PrefixLeaf(removed[0].VrfOutput, RandomBytes()));
                }

                _leaves.RemoveAll(item => removed.Contains(item.Leaf));
                PrefixNode? after = null;
                foreach (PrefixLeaf leaf in _leaves.Select(item => item.Leaf).Concat(added))
                {
                    after = PrefixTree.Insert(after, leaf);
                }

                // The leaves that are nearer to the root than before
                PrefixLeaf[] moved = [.. _leaves.Select(item => item.Leaf).Where(leaf => Depth(after, leaf) < Depth(before, leaf))];
                _leaves.AddRange(added.Select(leaf => (leaf, _data.Size)));
                _data.Append(_time, after);
                PrefixLeaf[] all = [.. Sort([.. added]), .. Sort([.. removed]), .. Sort(moved)];
                return new AuditorUpdate(_time, Sort([.. added]), Sort([.. removed]), Sort(moved), PrefixTree.Prove(before, [.. all.Select(leaf => leaf.VrfOutput)]));
            }

            private static byte Depth(PrefixNode? tree, PrefixLeaf leaf)
            {
                return PrefixTree.Prove(tree, [leaf.VrfOutput]).Results[0].Depth;
            }

            private byte[] RandomBytes()
            {
                byte[] data = new byte[32];
                random.NextBytes(data);
                return data;
            }
        }
    }
}
