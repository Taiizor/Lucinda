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
            AssertDishonest(network.TrySearch(bob, "alice"));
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
            TransparencyAuditor auditor = Value(TransparencyAuditor.Import(network.Log.Configuration, other.PrivateKey, network.Auditor.Export()));
            byte[] head = Value(auditor.SignTreeHead());
            AssertDishonest(network.Log.SetAuditorTreeHead(head));

            TransparencyClient bob = network.CreateClient();
            TransparencyRequest request = Value(bob.CreateSearchRequest("alice"));
            AuditorTreeHead honest = ReadHead(Value(network.Auditor.SignTreeHead()));
            foreach ((AuditorTreeHead changed, string message) in ((AuditorTreeHead, string)[])
            [
                (ReadHead(head), "signature of the auditor"),
                (new AuditorTreeHead(honest.Timestamp, 1, honest.Signature), "signature of the auditor"),
                (new AuditorTreeHead(honest.Timestamp, 0, honest.Signature), "recently"),
                (new AuditorTreeHead(honest.Timestamp, 3, honest.Signature), "recently"),
                (new AuditorTreeHead(honest.Timestamp + 1, honest.Size, honest.Signature), "recently"),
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
                    auditor = Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, auditor.Export()));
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
            AssertRejected("could not see", Create(later - 1, [], [recent[0]], []));
            TransparencyAuditor other = Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, state));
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
                return Value(TransparencyAuditor.Import(auditor.Configuration, network.ThirdPartyKey, data)).Process(WireWriter.Write(update.Write));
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

            byte[] authorized = Value(network.Operator.Authorize(request));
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
            Assert.Equal(CryptoErrorCode.General, network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", Bytes("key 3")))).ErrorCode);
            TransparencyUpdateResult update = network.Update(alice, "alice", "key 3");
            Assert.False(update.IsOwnUpdate);
            Assert.Equal([Bytes("key 1"), Bytes("key 2")], update.Versions.Select(version => version.Value));
            update = network.Update(alice, "alice", "key 3");
            Assert.True(update.IsOwnUpdate);
            Assert.Equal(2u, Assert.Single(update.Versions).Version);

            // The values are pending until the owner mentions their version.
            Value(network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice"))));
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.AuthorizePending(Value(alice.CreateUpdateRequest("alice"))).ErrorCode);

            // A device that does not know the newest version gets to know it.
            TransparencyClient otherDevice = network.CreateClient();
            network.Own(otherDevice, "alice");
            network.Update(alice, "alice", "key 4");
            Assert.Equal([2, 1, 1], Enumerable.Range(0, 3).Select(_ => network.Update(otherDevice, "alice", "key 5").Versions.Count));
            update = network.Update(otherDevice, "alice", "key 5");
            Assert.Equal((true, 4u), (update.IsOwnUpdate, Assert.Single(update.Versions).Version));

            ManagerUpdateRequest Authorize(TransparencyRequest item)
            {
                return ManagerUpdateRequest.Read(new WireReader(Value(network.Operator.Authorize(item))), network.Log.Configuration);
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
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", tooMany))).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(Value(alice.CreateUpdateRequest("alice", new byte[65537]))).ErrorCode);
            foreach (uint version in (uint[])[1, 100, uint.MaxValue])
            {
                TransparencyRequest invented = new(TransparencyRequestType.Update, null, "alice") { GreatestVersion = version, Values = [Bytes("x")] };
                Assert.Equal(CryptoErrorCode.InvalidArgument, network.Operator.Authorize(invented).ErrorCode);
            }

            Assert.Equal(1u, Assert.Single(network.Update(alice, "alice", "key 2").Versions).Version);
        }

        /// <summary>A thief with the session of Alice makes the service operator and the log disagree as much as possible. Alice can replace her key nevertheless.</summary>
        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        public void LostVersions_DoNotLockTheLabel(int times)
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "stolen key");
            string[] values = [.. Enumerable.Repeat("x", 100)];
            for (int i = 0; i < times; i++)
            {
                network.LoseVersions("alice", 100, values);
            }

            TransparencyUpdateResult update;
            int requests = 0;
            do
            {
                update = network.Update(alice, "alice", "new key");
                Assert.InRange(++requests, 1, 10);
            }
            while (!update.IsOwnUpdate);

            Assert.Equal((uint)(1 + (times * 100) + 100), Assert.Single(update.Versions).Version);
            TransparencySearchResult found = network.Search(bob, "alice");
            Assert.Equal(Bytes("new key"), found.Value);
            Assert.Equal(Assert.Single(update.Versions).Version, found.Version);
            Assert.True(network.MonitorOwned(alice, "alice"));
            network.RestartLog();
            Assert.Equal(found.Version, network.Search(network.CreateClient(), "alice").Version);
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
