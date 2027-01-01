// <copyright file="HostileProofTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>
    /// Proofs of a log that lies cleverly: they have the right form and lead to the right root, so that exactly one check is left that can reject them.
    /// </summary>
    public class HostileProofTests
    {
        [Fact]
        public void Search_ForAnOldVersion_IsRejected()
        {
            TestLog log = CreateLog((3, 1), (6, 1));
            AssertRejected(log, "newer version", tree => tree.SearchGreatest(0));
            AssertAccepted(log, tree => tree.SearchGreatest(1));
        }

        [Fact]
        public void Search_ForAVersionInTheFuture_IsRejected()
        {
            TestLog log = CreateLog((3, 1), (6, 1));
            AssertRejected(log, "newest entry", tree => tree.SearchGreatest(2));
        }

        /// <summary>
        /// The draft does not look up a version again that an earlier entry of the same answer contains. A search therefore still finds a version that the newest entry has lost, and only
        /// monitoring notices it.
        /// </summary>
        [Fact]
        public void RemovedVersion_IsNoticedByMonitoringOnly()
        {
            TestLog log = CreateLog((3, 1), (11, 1), (12, -1));
            AssertAccepted(log, tree => Assert.Equal(11ul, tree.SearchGreatest(1)));

            // As soon as there is an entry above, it has to contain the version.
            log.Append(1010);
            log.Append(1010);
            log.Append(1010);
            AssertRejected(log, "anymore", tree => tree.Monitor(new Dictionary<ulong, uint> { [11] = 1 }, isOwner: false, null));
        }

        [Fact]
        public void Search_ForAVersionThatDoesNotExist_IsRejected()
        {
            // The last entry has the versions 0, 1 and 3, but not 2.
            TestLog log = CreateLog((3, 1));
            PrefixNode tree = log.Data.CurrentPrefixTree!;
            foreach (uint version in (uint[])[1, 3])
            {
                tree = PrefixTree.Insert(tree, new PrefixLeaf(TestLog.GetKey(version), TestLog.GetCommitment(version)));
            }

            log.Data.Append(1010, tree);
            AssertRejected(log, "does not exist", item => item.SearchFixed(2));
        }

        [Fact]
        public void Monitoring_OfARemovedVersion_IsRejected()
        {
            // Entry 6 has the version, and entry 7 above it does not.
            TestLog log = CreateLog((3, 1), (6, 1), (7, -1));
            AssertRejected(log, "anymore", tree => tree.Monitor(new Dictionary<ulong, uint> { [6] = 1 }, isOwner: false, null));
            AssertAccepted(log, tree => tree.Monitor(new Dictionary<ulong, uint> { [6] = 0 }, isOwner: false, null));
        }

        [Fact]
        public void Monitoring_OfAnOlderVersionInALaterEntry_IsRejected()
        {
            TestLog log = CreateLog((3, 1), (8, 1));
            AssertRejected(log, "older version", tree => tree.Monitor(new Dictionary<ulong, uint> { [8] = 1, [9] = 0 }, isOwner: false, null));
        }

        [Theory]
        [InlineData(0u, "does not know")]
        [InlineData(2u, "lacks")]
        public void DistinguishedEntry_WithAnotherVersion_IsRejected(uint version, string message)
        {
            TestLog log = CreateLog((3, 1), (6, 1));
            AssertRejected(log, message, tree => tree.VerifyGreatest(7, version));
            AssertRejected(log, "does not know", tree => tree.VerifyGreatest(7, null));
            AssertAccepted(log, tree => tree.VerifyGreatest(7, 1));
            AssertAccepted(log, tree => tree.VerifyGreatest(1, null));
        }

        [Fact]
        public void Update_ThatHidesAVersionBefore_IsRejected()
        {
            // The owner knows version 0. Version 1 exists since entry 9, but the log claims that entry 11 has added it.
            TestLog log = CreateLog((3, 1), (9, 1));
            AssertRejected(log, "does not know", tree => tree.VerifyUpdate(11, 0, 3, 1, entry => entry < 3 ? null : 0));
            AssertAccepted(log, tree => tree.VerifyUpdate(9, 0, 3, 1, entry => entry < 3 ? null : 0));
        }

        [Fact]
        public void Update_ThatLacksAVersion_IsRejected()
        {
            // The search for version 9 does not look up 6, and the user has to ask for it separately.
            TestLog log = CreateLog((3, 1), (9, 9));
            Assert.DoesNotContain(6u, BinaryLadder.GetVersions(9));
            AssertAccepted(log, tree => tree.VerifyUpdate(9, 0, 3, 9, entry => entry < 3 ? null : 0));

            TestLog other = CreateLog((3, 1));
            other.Data.Append(1010, PrefixTree.Remove(log.Data.CurrentPrefixTree, TestLog.GetKey(6)));
            AssertRejected(other, "not stored", tree => tree.VerifyUpdate(13, 0, 3, 9, entry => entry < 3 ? null : 0));
        }

        /// <summary>A user who sees the log for the first time compares the left child with the entries to its right.</summary>
        [Theory]
        [InlineData(3, 75, false)]
        [InlineData(3, 40, true)]
        [InlineData(5, 39, false)]
        [InlineData(5, 40, true)]
        public void Timestamps_MustGrowInBothDirections(int position, int timestamp, bool isValid)
        {
            // Entries 0 to 7 have the times 0 to 70.
            TestLog log = new(1000);
            for (int i = 0; i < 8; i++)
            {
                log.Append((ulong)(i == position ? timestamp : 10 * i), i == 4 ? 2 : 0);
            }

            CombinedTreeProver hostile = log.Prove(null, isHostile: true);
            hostile.UpdateView();
            hostile.SearchFixed(0);
            CombinedTreeProof proof = hostile.ToProof(null);
            Assert.Equal([70, log.Data.GetEntry(3).Timestamp, log.Data.GetEntry(5).Timestamp, 40], proof.Timestamps);
            if (isValid)
            {
                Evaluate(log.Verify(null, proof), tree => tree.SearchFixed(0));
                return;
            }

            TransparencyException exception = Assert.Throws<TransparencyException>(() => Evaluate(log.Verify(null, proof), tree => tree.SearchFixed(0)));
            Assert.Contains("order", exception.Message, StringComparison.Ordinal);
        }

        /// <summary>Section 12.3: there must be exactly the expected number of everything.</summary>
        [Fact]
        public void Proof_WithMoreOrLess_IsRejected()
        {
            TestLog log = CreateLog((3, 1), (6, 1));
            CombinedTreeProver prover = log.Prove(5);
            prover.UpdateView();
            prover.SearchGreatest(1);
            CombinedTreeProof proof = prover.ToProof(null);
            Evaluate(log.Verify(5, proof), Search);
            Assert.NotEmpty(proof.PrefixRoots);
            CombinedTreeProof[] changed =
            [
                new([.. proof.Timestamps, proof.Timestamps[^1]], proof.PrefixProofs, proof.PrefixRoots, proof.Inclusion),
                new(proof.Timestamps, [.. proof.PrefixProofs, proof.PrefixProofs[0]], proof.PrefixRoots, proof.Inclusion),
                new(proof.Timestamps, proof.PrefixProofs, [.. proof.PrefixRoots, new byte[32]], proof.Inclusion),
                new(proof.Timestamps, proof.PrefixProofs, proof.PrefixRoots, [.. proof.Inclusion, new byte[32]]),
                new(proof.Timestamps[..^1], proof.PrefixProofs, proof.PrefixRoots, proof.Inclusion),
                new(proof.Timestamps, proof.PrefixProofs[..^1], proof.PrefixRoots, proof.Inclusion),
                new(proof.Timestamps, proof.PrefixProofs, proof.PrefixRoots[..^1], proof.Inclusion),
                new(proof.Timestamps, proof.PrefixProofs, proof.PrefixRoots, proof.Inclusion[..^1]),
                new(proof.Timestamps, [new(proof.PrefixProofs[0].Results[..^1], proof.PrefixProofs[0].Elements), .. proof.PrefixProofs[1..]], proof.PrefixRoots, proof.Inclusion),
                new(
                    proof.Timestamps,
                    [new([.. proof.PrefixProofs[0].Results, proof.PrefixProofs[0].Results[0]], proof.PrefixProofs[0].Elements), .. proof.PrefixProofs[1..]],
                    proof.PrefixRoots,
                    proof.Inclusion),
            ];
            Assert.All(changed, item => Assert.Throws<TransparencyException>(() => Evaluate(log.Verify(5, item), Search)));

            static void Search(CombinedTree tree)
            {
                tree.SearchGreatest(1);
            }
        }

        /// <summary>A leaf at a place where no search looks for it could hide that the tree has the version.</summary>
        [Fact]
        public void PrefixTree_WithALeafAtAWrongPlace_IsRejected()
        {
            byte[] left = new byte[32];
            byte[] right = [0x80, .. new byte[31]];
            PrefixLeafNode leaf = new(new PrefixLeaf(right, new byte[32]));
            PrefixNode tree = new PrefixParentNode(leaf, new PrefixLeafNode(new PrefixLeaf([0xC0, .. new byte[31]], new byte[32])));
            PrefixProof proof = PrefixTree.Prove(tree, [left]);
            Assert.Equal(PrefixSearchResultType.NonInclusionLeaf, proof.Results[0].Type);
            Assert.Throws<TransparencyException>(() => PrefixTree.ComputeRoot(proof, [left], [null]));
        }

        /// <summary>Section 7: owners cannot check entries that have expired, so that a version may be one that nobody has checked.</summary>
        [Theory]
        [InlineData(1, 1000, 1100, false)] // Entry 7 is expired, and entry 9 is not distinguished.
        [InlineData(1, 1000, 1099, true)] // Entry 7 is not expired.
        [InlineData(1, 1060, 1100, true)] // Entry 9 is distinguished, and the version is the greatest there.
        [InlineData(2, 1000, 1100, false)]
        [InlineData(2, 1000, 1099, true)]
        [InlineData(2, 1060, 1100, false)] // Entry 9 is distinguished, but its owner has only checked version 4 there.
        public void Search_ForAVersionThatNobodyHasChecked_IsRejected(int count, int timestamp11, int timestamp12, bool isAccepted)
        {
            TestLog log = new(200, 250);
            for (int i = 0; i <= 12; i++)
            {
                int timestamp = i <= 7 ? 850 : i <= 10 ? 1000 : i == 11 ? timestamp11 : timestamp12;
                log.Append((ulong)timestamp, i == 2 ? 3 : i == 9 ? count : i == 10 ? 1 : 0);
            }

            CombinedTreeProof proof = Prove(log, null, tree => tree.SearchFixed(3));
            Exception? exception = Record.Exception(() => Evaluate(log.Verify(null, proof), tree => Assert.Equal(9ul, tree.SearchFixed(3))));
            Assert.Equal(isAccepted ? null : "This version of the label has expired.", exception?.Message);
        }

        [Fact]
        public void Entry_ExpiresAfterExactlyItsLifetime()
        {
            TestLog log = new(10, 100);
            log.Append(1000);
            log.Append(1001);
            log.Append(1100);
            CombinedTreeProver tree = log.Prove(null);
            Assert.Equal([true, false, false], Enumerable.Range(0, 3).Select(item => tree.IsExpired((ulong)item)));
        }

        [Fact]
        public void OwnerInit_FromAnEntryThatIsNotDistinguished_IsRejected()
        {
            TestLog log = CreateLog((3, 1));
            Assert.Throws<TransparencyException>(() => Evaluate(log.Prove(null), tree => tree.GetOwnerEntries(5)));
            AssertAccepted(log, tree => tree.GetOwnerEntries(7));
        }

        /// <summary>Creates a log with 12 entries, of which 7 and the entries above it are distinguished. The changes say how many versions an entry adds or removes.</summary>
        private static TestLog CreateLog(params (int Entry, int Versions)[] changes)
        {
            TestLog log = new(100);
            for (int i = 0; i <= 12; i++)
            {
                int versions = changes.FirstOrDefault(change => change.Entry == i).Versions;
                log.Append((ulong)(990 + i), Math.Max(versions, 0), Math.Max(-versions, 0));
            }

            return log;
        }

        private static void AssertRejected(TestLog log, string message, Action<CombinedTree> run)
        {
            foreach (ulong? previous in (ulong?[])[null, 2])
            {
                CombinedTreeProof proof = Prove(log, previous, run);
                TransparencyException exception = Assert.Throws<TransparencyException>(() => Evaluate(log.Verify(previous, proof), run));
                Assert.Contains(message, exception.Message, StringComparison.Ordinal);
            }
        }

        private static void AssertAccepted(TestLog log, Action<CombinedTree> run)
        {
            foreach (ulong? previous in (ulong?[])[null, 2])
            {
                Evaluate(log.Verify(previous, Prove(log, previous, run)), run);
            }
        }

        private static CombinedTreeProof Prove(TestLog log, ulong? previous, Action<CombinedTree> run)
        {
            CombinedTreeProver hostile = log.Prove(previous, isHostile: true);
            hostile.UpdateView();
            run(hostile);
            return hostile.ToProof(null);
        }

        private static void Evaluate(CombinedTree tree, Action<CombinedTree> run)
        {
            tree.UpdateView();
            run(tree);
            if (tree is CombinedTreeVerifier verifier)
            {
                VerifiedTree verified = verifier.Finish(null);
                Assert.Equal(tree.Size, verified.Retain(tree.Size).Size);
            }
        }
    }
}
