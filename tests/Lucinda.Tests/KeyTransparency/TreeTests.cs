// <copyright file="TreeTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>Compares the trees with models that compute everything from the definitions of the draft.</summary>
    public class TreeTests
    {
        private const int Seed = 4711;

        [Fact]
        public void SearchTree_MatchesTheDraft()
        {
            // Figure 8, section 4.1 and appendix C.1
            Assert.Equal([7, 11, 13], ImplicitSearchTree.GetFrontier(14));
            Assert.Equal([31, 47, 49], ImplicitSearchTree.GetFrontier(50));
            Assert.Equal([7, 11, 12], ImplicitSearchTree.GetFrontier(13));
            Assert.Equal([7, 3, 5], ImplicitSearchTree.GetAncestors(4, 14));
            Assert.Equal([0], ImplicitSearchTree.GetFrontier(1));
            Assert.Equal(62, ImplicitSearchTree.GetFrontier(ImplicitSearchTree.MaximumSize - 1).Count);
            Assert.Throws<TransparencyException>(() => ImplicitSearchTree.GetAncestors(14, 14));
            Assert.Throws<TransparencyException>(() => ImplicitSearchTree.GetFrontier(0));
        }

        [Fact]
        public void SearchTree_MatchesItsInductiveDefinition()
        {
            for (int size = 1; size <= 70; size++)
            {
                Check(0, size, []);

                void Check(int start, int count, List<ulong> ancestors)
                {
                    if (count == 0)
                    {
                        return;
                    }

                    int root = 1;
                    while (2 * root <= count)
                    {
                        root *= 2;
                    }

                    root--;
                    ulong entry = (ulong)(start + root);
                    Assert.Equal(ancestors, ImplicitSearchTree.GetAncestors(entry, (ulong)size));
                    Assert.Equal(root > 0, ImplicitSearchTree.HasLeft(entry));
                    Assert.Equal(count - root - 1 > 0, ImplicitSearchTree.HasRight(entry, (ulong)size));
                    Check(start, root, [.. ancestors, entry]);
                    Check(start + root + 1, count - root - 1, [.. ancestors, entry]);
                }
            }
        }

        [Theory]
        [InlineData(0u, "0 1")]
        [InlineData(1u, "0 1 3 2")]
        [InlineData(2u, "0 1 3 2")] // appendix C.1
        [InlineData(6u, "0 1 3 7 5 6")] // section 5
        public void BinaryLadder_MatchesTheDraft(uint greatest, string versions)
        {
            Assert.Equal(versions, string.Join(" ", BinaryLadder.GetVersions(greatest)));
        }

        [Fact]
        public void BinaryLadder_IdentifiesTheGreatestVersion()
        {
            uint[] candidates = [.. Enumerable.Range(0, 70).Select(item => (uint)item), 1u << 31, uint.MaxValue - 1, uint.MaxValue];
            foreach (uint greatest in candidates)
            {
                List<uint> ladder = BinaryLadder.GetVersions(greatest);
                Assert.Equal(ladder.Count, ladder.Distinct().Count());
                Assert.True(greatest == uint.MaxValue || ladder.Contains(greatest + 1));
                Assert.Contains(greatest, ladder);

                // Until the first surprise, the lookups do not depend on the actual version.
                foreach (uint actual in candidates)
                {
                    List<uint> other = BinaryLadder.GetVersions(actual);
                    for (int i = 0; i < ladder.Count; i++)
                    {
                        Assert.Equal(ladder[i], other[i]);
                        if (ladder[i] <= actual != ladder[i] <= greatest)
                        {
                            break;
                        }
                    }
                }
            }
        }

        [Fact]
        public void PrefixTree_MatchesTheModel_AndItsProofs()
        {
            Random random = new(Seed);
            for (int round = 0; round < 60; round++)
            {
                PrefixNode? tree = null;
                List<PrefixLeaf> leaves = [];
                List<byte[]> keys = [.. Enumerable.Range(0, 40).Select(_ => RandomKey(random))];
                foreach (byte[] key in keys.DistinctBy(Convert.ToHexString).Take(random.Next(0, 25)))
                {
                    leaves.Add(new PrefixLeaf(key, RandomBytes(random, 32)));
                    tree = PrefixTree.Insert(tree, leaves[^1]);
                }

                Assert.Equal(ComputePrefixRoot(leaves, 0), PrefixTree.GetValue(tree));

                List<byte[]> searches = [.. keys.OrderBy(_ => random.Next()).DistinctBy(Convert.ToHexString).Take(random.Next(0, 8))];
                byte[]?[] commitments = [.. searches.Select(search => leaves.Find(leaf => leaf.VrfOutput.SequenceEqual(search))?.Commitment)];
                PrefixProof proof = PrefixTree.Prove(tree, searches);
                Assert.Equal(commitments.Select(item => item != null), proof.Results.Select(result => result.Type == PrefixSearchResultType.Inclusion));
                Assert.Equal(PrefixTree.GetValue(tree), PrefixTree.ComputeRoot(RoundTrip(proof, PrefixProof.Read, (item, writer) => item.Write(writer)), searches, commitments));
                CheckChangedProofs(proof, searches, commitments, PrefixTree.GetValue(tree));
            }
        }

        /// <summary>Every user must come to the same result about a version: no other result leads to the same root.</summary>
        private static void CheckChangedProofs(PrefixProof proof, List<byte[]> searches, byte[]?[] commitments, byte[] root)
        {
            byte[] zero = new byte[32];
            for (int i = 0; i < proof.Results.Length; i++)
            {
                PrefixSearchResult result = proof.Results[i];
                PrefixLeaf own = new(searches[i], commitments[i] ?? zero);
                byte[] other = [.. searches[i]];
                other[31] ^= 1;
                foreach (PrefixSearchResult changed in (PrefixSearchResult[])
                [
                    new(PrefixSearchResultType.Inclusion, null, result.Depth),
                    new(PrefixSearchResultType.NonInclusionParent, null, result.Depth),
                    new(PrefixSearchResultType.NonInclusionLeaf, own, result.Depth),
                    new(PrefixSearchResultType.NonInclusionLeaf, new PrefixLeaf(other, own.Commitment), result.Depth),
                    new(result.Type, result.Leaf, (byte)(result.Depth + 1)),
                    new(result.Type, result.Leaf, (byte)(result.Depth - 1)),
                ])
                {
                    if (changed.Type == result.Type && changed.Depth == result.Depth && changed.Leaf == null)
                    {
                        continue;
                    }

                    PrefixSearchResult[] results = [.. proof.Results];
                    results[i] = changed;
                    Assert.False(IsRoot(new PrefixProof(results, proof.Elements), [.. commitments.Select((item, index) => index == i ? item ?? zero : item)]));
                }
            }

            Assert.False(IsRoot(new PrefixProof(proof.Results, [.. proof.Elements, zero]), commitments));
            if (proof.Elements.Length > 0)
            {
                Assert.False(IsRoot(new PrefixProof(proof.Results, proof.Elements[1..]), commitments));
            }

            bool IsRoot(PrefixProof candidate, byte[]?[] known)
            {
                try
                {
                    return PrefixTree.ComputeRoot(candidate, searches, known).SequenceEqual(root);
                }
                catch (TransparencyException)
                {
                    return false;
                }
            }
        }

        [Fact]
        public void LogTree_MatchesTheModel_AndItsProofs()
        {
            Random random = new(Seed);
            List<byte[]> leaves = [.. Enumerable.Range(0, 70).Select(_ => RandomBytes(random, 32))];
            LogTree tree = new();
            for (int size = 1; size <= leaves.Count; size++)
            {
                tree.Append(leaves[size - 1]);
                Assert.Equal(ComputeLogRoot(leaves, 0, size), LogTree.ComputeRoot((ulong)size, tree.GetFullSubtreeValues((ulong)size)));
                for (int round = 0; round < 20; round++)
                {
                    ulong? previous = random.Next(3) == 0 ? null : (ulong)random.Next(1, size + 1);
                    ulong? auditor = random.Next(3) == 0 ? (ulong)random.Next(1, size + 1) : null;
                    Dictionary<ulong, byte[]> included = Enumerable.Range(0, random.Next(0, 6)).Select(_ => random.Next(size)).Distinct().ToDictionary(item => (ulong)item, item => leaves[item]);
                    byte[][] retained = tree.GetFullSubtreeValues(previous ?? 0);
                    List<byte[]> elements = [];
                    _ = new LogTreeProof((ulong)size, previous, retained, included, auditor, subtree =>
                    {
                        elements.Add(tree.GetValue(subtree));
                        return elements[^1];
                    });

                    LogTreeProof proof = Verify(retained, included, elements);
                    Assert.Equal(ComputeLogRoot(leaves, 0, size), GetRoot(proof, size));
                    foreach (ulong known in included.Keys.Select(item => item + 1).Append(previous ?? (ulong)size).Append(auditor ?? (ulong)size))
                    {
                        Assert.Equal(ComputeLogRoot(leaves, 0, (int)known), GetRoot(proof, (int)known));
                    }

                    // Nothing of the proof is superfluous, and every value counts.
                    for (int i = 0; i < elements.Count; i++)
                    {
                        List<byte[]> changed = [.. elements];
                        changed[i] = RandomBytes(random, 32);
                        CheckChangedProof(retained, changed);
                    }

                    if (retained.Length > 0)
                    {
                        byte[][] changed = [.. retained];
                        changed[random.Next(changed.Length)] = RandomBytes(random, 32);
                        CheckChangedProof(changed, elements);
                    }

                    // Either the user notices that it does not continue the known log, or it leads to another root, for which there is no signature.
                    void CheckChangedProof(byte[][] kept, List<byte[]> values)
                    {
                        try
                        {
                            Assert.NotEqual(ComputeLogRoot(leaves, 0, size), GetRoot(Verify(kept, included, values), size));
                        }
                        catch (TransparencyException)
                        {
                        }
                    }

                    LogTreeProof Verify(byte[][] kept, Dictionary<ulong, byte[]> shown, List<byte[]> values)
                    {
                        int used = 0;
                        LogTreeProof result = new((ulong)size, previous, kept, shown, auditor, _ => values[used++]);
                        Assert.Equal(values.Count, used);
                        return result;
                    }
                }
            }

            static byte[] GetRoot(LogTreeProof proof, int size)
            {
                return LogTree.ComputeRoot((ulong)size, proof.GetFullSubtreeValues((ulong)size));
            }
        }

        [Fact]
        public void IsDistinguished_MatchesTheModel()
        {
            Random random = new(Seed);
            for (int round = 0; round < 200; round++)
            {
                TestLog log = new(random.Next(0, 30));
                int size = random.Next(1, 60);
                ulong time = 1000;
                for (int i = 0; i < size; i++)
                {
                    log.Append(time += (ulong)random.Next(0, 12));
                }

                HashSet<ulong> expected = [];
                Find(0, size, 0, time);
                CombinedTreeProver tree = log.Prove(null);
                Assert.Equal(expected.OrderBy(item => item), Enumerable.Range(0, size).Select(item => (ulong)item).Where(tree.IsDistinguished));
                Assert.Equal(expected.Count == 0 ? null : expected.Max(), tree.GetRightmostDistinguished());
                Assert.Equal(expected.OrderByDescending(item => item).Take(4), log.Prove(null).GetRecentDistinguished(null, 4));

                ulong stop = (ulong)random.Next(size);
                Assert.Equal(expected.Where(item => item > stop).OrderByDescending(item => item).Take(4), log.Prove(null).GetRecentDistinguished(stop, 4));

                void Find(int start, int count, ulong left, ulong right)
                {
                    if (count == 0 || right - left < log.Configuration.Window)
                    {
                        return;
                    }

                    int root = (1 << System.Numerics.BitOperations.Log2((uint)count)) - 1;
                    ulong timestamp = log.Data.GetEntry((ulong)(start + root)).Timestamp;
                    expected.Add((ulong)(start + root));
                    Find(start, root, left, timestamp);
                    Find(start + root + 1, count - root - 1, timestamp, right);
                }
            }
        }

        /// <summary>The worked example of appendix C.1, with the exact content of the proof.</summary>
        [Fact]
        public void GreatestVersionSearch_MatchesTheWorkedExample()
        {
            TestLog log = new(1000);
            ulong[] timestamps = [10, 20, 30, 40, 50, 60, 70, 2000, 2100, 2200, 2300, 2400, 3390];
            for (int i = 0; i < timestamps.Length; i++)
            {
                // The label gets its versions in the entries 2, 5 and 9. The other entries change something else.
                log.Append(timestamps[i], i is 2 or 5 or 9 ? 1 : 0);
            }

            CombinedTreeProver prover = log.Prove(4);
            prover.UpdateView();
            Assert.Equal(11ul, prover.SearchGreatest(2));
            CombinedTreeProof proof = prover.ToProof(null);

            Assert.Equal([timestamps[7], timestamps[11], timestamps[12]], proof.Timestamps);
            Assert.Equal(2, proof.PrefixProofs.Length);
            Assert.Equal(
                [PrefixSearchResultType.Inclusion, PrefixSearchResultType.Inclusion, null, PrefixSearchResultType.Inclusion],
                proof.PrefixProofs[0].Results.Select(result => result.Type == PrefixSearchResultType.Inclusion ? result.Type : (PrefixSearchResultType?)null));
            Assert.NotEqual(PrefixSearchResultType.Inclusion, Assert.Single(proof.PrefixProofs[1].Results).Type);
            Assert.Equal(log.Data.GetEntry(7).PrefixRoot, Assert.Single(proof.PrefixRoots));
            Assert.Equal(
                (Subtree[])[new(4, 2), new(6, 1), new(8, 2), new(10, 1)],
                proof.Inclusion.Select(element => Enumerable.Range(0, 4).SelectMany(level => Enumerable.Range(0, 13 >> level).Select(index => new Subtree((ulong)(index << level), 1ul << level)))
                    .Single(subtree => log.Data.Tree.GetValue(subtree).SequenceEqual(element))));

            CombinedTreeVerifier verifier = log.Verify(4, proof);
            verifier.UpdateView();
            Assert.Equal(11ul, verifier.SearchGreatest(2));
            VerifiedTree verified = verifier.Finish(null);
            Assert.Equal(LogTree.ComputeRoot(13, log.Data.Tree.GetFullSubtreeValues(13)), verified.GetRoot(13));
            RetainedTree retained = RoundTrip(verified.Retain(13), RetainedTree.Read, (item, writer) => item.Write(writer));
            Assert.Equal(log.Data.Tree.GetFullSubtreeValues(13), retained.Subtrees);
            Assert.Equal([timestamps[7], timestamps[11], timestamps[12]], retained.Frontier.Select(entry => entry.Timestamp));
        }

        private static T RoundTrip<T>(T value, Func<WireReader, T> read, Action<T, WireWriter> write)
        {
            WireWriter writer = new();
            write(value, writer);
            WireReader reader = new(writer.ToArray());
            T result = read(reader);
            reader.End();
            return result;
        }

        private static byte[] RandomBytes(Random random, int count)
        {
            byte[] data = new byte[count];
            random.NextBytes(data);
            return data;
        }

        /// <summary>Returns a key that often has a long prefix in common with others.</summary>
        private static byte[] RandomKey(Random random)
        {
            byte[] key = new byte[32];
            key[0] = (byte)(random.Next(4) << 6);
            key[random.Next(3)] |= (byte)random.Next(8);
            key[30] = (byte)random.Next(2);
            return key;
        }

        /// <summary>Section 3.3: a tree depends only on its content.</summary>
        private static byte[] ComputePrefixRoot(List<PrefixLeaf> leaves, int depth)
        {
            return leaves.Count switch
            {
                0 => new byte[32],
                1 => SuiteAlgorithms.Hash([2, .. leaves[0].VrfOutput, .. leaves[0].Commitment]),
                _ => SuiteAlgorithms.Hash(
                [
                    3,
                    .. ComputePrefixRoot(leaves.FindAll(leaf => Bits(leaf)[depth] == '0'), depth + 1),
                    .. ComputePrefixRoot(leaves.FindAll(leaf => Bits(leaf)[depth] == '1'), depth + 1),
                ]),
            };

            static string Bits(PrefixLeaf leaf)
            {
                return string.Concat(leaf.VrfOutput.Select(item => Convert.ToString(item, 2).PadLeft(8, '0')));
            }
        }

        /// <summary>Section 3.2: the left part of a tree is the largest one with 2^n leaves that is not the whole tree.</summary>
        private static byte[] ComputeLogRoot(List<byte[]> leaves, int start, int count)
        {
            if (count == 1)
            {
                return leaves[start];
            }

            int left = 1;
            while (2 * left < count)
            {
                left *= 2;
            }

            int right = count - left;
            return SuiteAlgorithms.Hash(
                [(byte)(left == 1 ? 0 : 1), .. ComputeLogRoot(leaves, start, left), (byte)(right == 1 ? 0 : 1), .. ComputeLogRoot(leaves, start + left, right)]);
        }
    }
}
