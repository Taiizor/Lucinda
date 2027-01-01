// <copyright file="ClientStateTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.KeyTransparency.Trees;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>What a client remembers has to show every lie sooner or later. But an honest log must never look dishonest, whatever happens on the way or during the holidays.</summary>
    public class ClientStateTests
    {
        private readonly TransparencyNetwork _network;
        private readonly TransparencyClient _alice;
        private readonly TransparencyClient _bob;

        public ClientStateTests()
            : this(new TransparencyNetwork())
        {
        }

        private ClientStateTests(TransparencyNetwork network)
        {
            _network = network;
            _alice = network.CreateClient();
            _bob = network.CreateClient();
            network.Own(_alice, "alice");
        }

        /// <summary>
        /// The operator invents a log with a huge number of entries for a single credential. The real one never reaches the position that could confirm it. The time of the next real entry shows
        /// the difference.
        /// </summary>
        [Theory]
        [InlineData(TransparencyDeploymentMode.ContactMonitoring, 40)]
        [InlineData(TransparencyDeploymentMode.ContactMonitoring, 6)]
        [InlineData(TransparencyDeploymentMode.ThirdPartyAuditing, 61)]
        public void Credential_FromAnInventedLog_IsContradicted(TransparencyDeploymentMode mode, int bits)
        {
            ClientStateTests test = new(new TransparencyNetwork(mode: mode));
            TransparencyNetwork network = test._network;
            network.Update(test._alice, "alice", "key");
            test.Wait(30);
            network.UpdateDistinguished(test._bob);
            ulong position = test._bob.DistinguishedPositions[^1];
            byte[] credential = InventedTree.CreateCredential(network, "alice", "wrong key", position, (1UL << bits) + 5, network.Now);
            TransparencyCredential result = Value(test._bob.VerifyCredential(credential));
            Assert.Equal(Bytes("wrong key"), result.Value);
            Assert.Equal((false, network.Now), (result.IsConfirmed, result.AsOf));
            Assert.False(Assert.Single(test._bob.PendingCredentials).NeedsConfirmation);

            test.Wait(30);
            network.UpdateDistinguished(test._bob);
            TransparencyPendingCredential pending = Assert.Single(network.Restart(test._bob).PendingCredentials);
            Assert.True(pending.NeedsConfirmation);
            Assert.True(pending.IsContradicted);
            AssertDishonest(test._bob.ConfirmCredential(credential, WireWriter.Write(new CombinedTreeProof([], [], [], []).Write)));
            AssertDishonest(test._bob.VerifyCredential(credential));
        }

        /// <summary>A time in the future would delay that, and is rejected. One in the past is contradicted at once.</summary>
        [Fact]
        public void Credential_WithAWrongTime_IsRejected()
        {
            _network.Update(_alice, "alice", "key");
            Wait(30);
            _network.UpdateDistinguished(_bob);
            ulong position = _bob.DistinguishedPositions[^1];
            TimeSpan ahead = _network.Log.Configuration.MaximumAhead;
            Assert.Equal(CryptoErrorCode.General, Verify(_network.Now + ahead + TimeSpan.FromSeconds(1)).ErrorCode);
            Assert.Equal(CryptoErrorCode.General, Verify(_network.Now + TimeSpan.FromDays(365_000)).ErrorCode);
            Assert.True(Verify(_network.Now + ahead).IsSuccess);
            Wait(1);
            _network.Search(_bob, "alice");
            AssertDishonest(Verify(_network.Now - TimeSpan.FromMinutes(1)));

            // The real log gets past the size of the invented one, and is still at an earlier time.
            const ulong Size = 69;
            _bob.PendingCredentials.ToList().ForEach(pending => _bob.RemovePendingCredential(pending.Data));
            Assert.True(Verify(_network.Now + ahead, Size).IsSuccess);
            Assert.False(Assert.Single(_bob.PendingCredentials).IsContradicted);
            _network.Now += TimeSpan.FromSeconds(1);
            while (_network.Log.Size <= Size)
            {
                Value(_network.Log.Refresh());
            }

            _network.Search(_bob, "alice");
            Assert.True(Assert.Single(_bob.PendingCredentials).IsContradicted);

            CryptoResult<TransparencyCredential> Verify(DateTimeOffset time, ulong size = 1UL << 30)
            {
                return _bob.VerifyCredential(InventedTree.CreateCredential(_network, "alice", "wrong key", position, size, time));
            }
        }

        /// <summary>Bob comes back from his holidays. The first entry that could confirm the credential is not a recent one any more.</summary>
        [Theory]
        [InlineData(2)]
        [InlineData(9)]
        [InlineData(25)]
        public void PendingCredential_CanBeConfirmedAfterALongTime(int days)
        {
            Wait(32);
            _network.Update(_alice, "alice", "key");
            _network.UpdateDistinguished(_bob);
            byte[] credential = Value(_network.Log.CreateCredential("alice"));
            Assert.False(Value(_bob.VerifyCredential(credential)).IsConfirmed);
            Wait(24 * days);
            _network.UpdateDistinguished(_bob);
            TransparencyPendingCredential? pending = _bob.PendingCredentials.SingleOrDefault();
            if (pending == null)
            {
                return;
            }

            Assert.False(pending.IsContradicted);
            Assert.Contains(pending.ConfirmingPosition!.Value, _bob.DistinguishedPositions);
            Assert.True(Value(_bob.ConfirmCredential(credential, Value(_network.Log.CreateCredentialUpdate(credential, pending.ConfirmingPosition)))));
            Assert.Empty(_bob.PendingCredentials);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredentialUpdate(credential, 0).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredentialUpdate(credential, _network.Log.Size).ErrorCode);
        }

        /// <summary>
        /// Bob was not online for just so long that he does not know the entry any more in which the search for the credential has ended, but the next one, which is still older than the
        /// credential itself. That one cannot confirm anything.
        /// </summary>
        [Fact]
        public void PendingCredential_IsOnlyConfirmedByANewerEntry()
        {
            int older = 0;
            for (int hours = 120; hours <= 180; hours += 8)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                test.Wait(32);
                test._network.UpdateDistinguished(test._bob);
                ulong known = test._bob.DistinguishedPositions[^1];
                test._network.Update(test._alice, "alice", "key");
                test.Wait(117);
                ulong last = test._network.Log.Size - 1;
                byte[] credential = Value(test._network.Log.CreateCredential("alice", known));
                Assert.False(Value(test._bob.VerifyCredential(credential)).IsConfirmed);
                test.Wait(hours);
                test._network.UpdateDistinguished(test._bob);
                if (test._bob.PendingCredentials.SingleOrDefault() is not { } pending)
                {
                    continue;
                }

                older += test._bob.DistinguishedPositions[0] < last ? 1 : 0;
                Assert.False(pending.IsContradicted);
                Assert.True(pending.ConfirmingPosition >= last);
                Assert.True(Value(test._bob.ConfirmCredential(credential, Value(test._network.Log.CreateCredentialUpdate(credential, pending.ConfirmingPosition)))));
            }

            Assert.True(older > 0);
        }

        /// <summary>The credential refers to an old entry, but Bob knows a newer one that confirms it already.</summary>
        [Fact]
        public void Credential_ThatTheClientCanConfirmItself_IsNotPending()
        {
            int confirmed = 0;
            for (int hours = 24; hours < 40; hours++)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                test._network.Update(test._alice, "alice", "key 1");
                test.Wait(hours);
                test._network.UpdateDistinguished(test._bob);
                ulong known = test._bob.DistinguishedPositions[^1];
                test._network.Update(test._alice, "alice", "key 2");
                test.Wait(40);
                test._network.UpdateDistinguished(test._bob);
                byte[] credential = Value(test._network.Log.CreateCredential("alice", known));
                if (Value(test._bob.VerifyCredential(credential)).IsConfirmed)
                {
                    Assert.Empty(test._bob.PendingCredentials);
                    confirmed++;
                    continue;
                }

                TransparencyPendingCredential pending = Assert.Single(test._bob.PendingCredentials);
                Assert.False(pending.IsContradicted);
                if (pending.ConfirmingPosition is ulong position)
                {
                    Assert.True(Value(test._bob.ConfirmCredential(credential, Value(test._network.Log.CreateCredentialUpdate(credential, position)))));
                }
            }

            Assert.True(confirmed > 0);
        }

        /// <summary>Everybody can ask the log for credentials of Alice. Many of them must not keep Bob from accepting the one that she sends herself, and only different versions need space.</summary>
        [Fact]
        public void PendingCredentials_AreLimited()
        {
            Wait(30);
            _network.UpdateDistinguished(_bob);
            _network.Update(_alice, "alice", "key");
            ulong position = _bob.DistinguishedPositions[^1];
            for (int i = 0; i < 20; i++)
            {
                Assert.Equal(Bytes("key"), Value(_bob.VerifyCredential(Create())).Value);
            }

            // The oldest one, and the newest one
            Assert.Equal([_network.Now.AddSeconds(-19), _network.Now], _bob.PendingCredentials.Select(pending => pending.AsOf));
            for (int i = 1; i < TransparencyClient.MaximumPendingPerLabel; i++)
            {
                _network.Update(_alice, "alice", $"key {i}");
                byte[] credential = Create();
                Value(_bob.VerifyCredential(credential));
                Value(_bob.VerifyCredential(credential));
            }

            _network.Update(_alice, "alice", "last key");
            Assert.Equal(CryptoErrorCode.General, _bob.VerifyCredential(Create()).ErrorCode);
            Assert.Equal(TransparencyClient.MaximumPendingPerLabel + 1, _bob.PendingCredentials.Count);
            Assert.True(_bob.RemovePendingCredential(_bob.PendingCredentials[^1].Data));
            Value(_bob.VerifyCredential(Create()));

            byte[] Create()
            {
                _network.Now += TimeSpan.FromSeconds(1);
                Value(_network.Log.Refresh());
                return Value(_network.Log.CreateCredential("alice", position));
            }
        }

        /// <summary>The application knows from whom the message is. A credential of somebody else is not even remembered.</summary>
        [Fact]
        public void CredentialOfAnotherLabel_IsNotRemembered()
        {
            Wait(30);
            _network.UpdateDistinguished(_bob);
            _network.Update(_alice, "alice", "key");
            byte[] credential = Value(_network.Log.CreateCredential("alice", _bob.DistinguishedPositions[^1]));
            Assert.Equal(CryptoErrorCode.InvalidArgument, _bob.VerifyCredential(credential, "carol").ErrorCode);
            Assert.Empty(_bob.PendingCredentials);
            Assert.False(Value(_bob.VerifyCredential(credential, "alice")).IsConfirmed);
            Assert.Single(_bob.PendingCredentials);
        }

        /// <summary>The log signs two credentials that cannot both be true. Bob does not have to wait until one of them cannot be confirmed.</summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void CredentialsThatContradictEachOther_AreNoticed(bool isSameVersion)
        {
            Wait(30);
            _network.UpdateDistinguished(_bob);
            _network.Update(_alice, "alice", "key 0");
            TransparencyNetwork fork = new(_network);
            if (!isSameVersion)
            {
                Value(_network.Log.Publish([new("alice", Bytes("key 1"))]));
            }

            // Afterwards both histories have the same version with another value, or the second one is longer and still has an older version.
            Value((isSameVersion ? _network : fork).Log.Publish([new(isSameVersion ? "alice" : "carol", Bytes("key 1"))]));
            fork.Now = _network.Now;
            Value(fork.Log.Publish([new(isSameVersion ? "alice" : "carol", Bytes("wrong key"))]));
            ulong position = _bob.DistinguishedPositions[^1];
            byte[][] credentials = [Value(_network.Log.CreateCredential("alice", position)), Value(fork.Log.CreateCredential("alice", position))];
            TransparencyClient other = _network.Restart(_bob);
            Value(_bob.VerifyCredential(credentials[0]));
            AssertDishonest(_bob.VerifyCredential(credentials[1]));
            Value(other.VerifyCredential(credentials[1]));
            AssertDishonest(other.VerifyCredential(credentials[0]));
            Assert.Single(other.PendingCredentials);
        }

        /// <summary>
        /// Alice has replaced a stolen key. The log hides that in a credential for Bob, which claims to be newer. All users know the entry with the stolen key, so the version itself is confirmed.
        /// But the credential must not seem to be newer than this entry.
        /// </summary>
        [Fact]
        public void Credential_IsNotNewerThanWhatConfirmsIt()
        {
            int confirmed = 0;
            for (int start = 24; start < 72; start += 2)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                TransparencyNetwork network = test._network;
                test.Wait(start);
                network.UpdateDistinguished(test._bob);
                ulong position = test._bob.DistinguishedPositions[^1];
                Value(network.Log.Publish([new("alice", Bytes("stolen key"))]));
                test.Wait(1);
                TransparencyNetwork fork = new(network);
                Value(network.Log.Publish([new("alice", Bytes("new key"))]));
                DateTimeOffset replaced = network.Now;
                for (int i = 0; i < 20; i++)
                {
                    test.Wait(1);
                    fork.Now = network.Now;
                    Value(fork.Log.Refresh());
                }

                network.UpdateDistinguished(test._bob);
                CryptoResult<byte[]> forged = fork.Log.CreateCredential("alice", position);
                if (forged.IsSuccess && test._bob.VerifyCredential(forged.Value) is { IsSuccess: true } result)
                {
                    Assert.Equal(Bytes("stolen key"), result.Value.Value);
                    confirmed += result.Value.IsConfirmed ? 1 : 0;
                    Assert.Equal(!result.Value.IsConfirmed, result.Value.AsOf > replaced);
                }
            }

            Assert.True(confirmed > 0);
        }

        /// <summary>
        /// Bob waits for the confirmation of an honest credential with a key that was stolen later. Alice replaces it, and the log invents a newer credential with the old key to hide that. Nobody can confirm
        /// it, so Bob is warned.
        /// </summary>
        [Fact]
        public void InventedNewerCredential_IsNotForgotten()
        {
            int noticed = 0;
            int accepted = 0;
            for (int start = 31; start < 55; start += 2)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                TransparencyNetwork network = test._network;
                test.Wait(start);
                network.UpdateDistinguished(test._bob);
                ulong position = test._bob.DistinguishedPositions[^1];
                Value(network.Log.Publish([new("alice", Bytes("stolen key"))]));
                test.Wait(1);
                Assert.False(Value(test._bob.VerifyCredential(Value(network.Log.CreateCredential("alice", position)), "alice")).IsConfirmed);
                TransparencyNetwork fork = new(network);
                Value(network.Log.Publish([new("alice", Bytes("new key"))]));
                for (int i = 0; i < 3; i++)
                {
                    test.Wait(1);
                    fork.Now = network.Now;
                    Value(fork.Log.Refresh());
                }

                TransparencyCredential found = Value(test._bob.VerifyCredential(Value(fork.Log.CreateCredential("alice", position)), "alice"));
                Assert.Equal((false, network.Now), (found.IsConfirmed, found.AsOf));
                accepted++;
                bool isNoticed = false;
                for (int day = 0; day < 9; day++)
                {
                    test.Wait(24);
                    network.UpdateDistinguished(test._bob);
                    foreach (TransparencyPendingCredential pending in test._bob.PendingCredentials)
                    {
                        isNoticed |= pending.IsContradicted || network.Now - pending.AsOf > TimeSpan.FromDays(7);
                        if (pending.ConfirmingPosition is ulong confirming && network.Log.CreateCredentialUpdate(pending.Data, confirming) is { IsSuccess: true } update)
                        {
                            test._bob.ConfirmCredential(pending.Data, update.Value);
                        }
                    }
                }

                // When the entry with the stolen key itself is known to all users, the version counts as confirmed, see section 14.2.
                noticed += isNoticed ? 1 : 0;
            }

            Assert.InRange(noticed, accepted - 2, accepted);
        }

        [Fact]
        public void Credential_FromTheFutureIsNoProofOfAnything()
        {
            Wait(30);
            _network.UpdateDistinguished(_bob);
            _network.Update(_alice, "alice", "key");
            byte[] credential = Value(_network.Log.CreateCredential("alice"));
            _network.Now -= TimeSpan.FromMinutes(10);
            Assert.Equal(CryptoErrorCode.General, _bob.VerifyCredential(credential).ErrorCode);
            Assert.Empty(_bob.PendingCredentials);
        }

        /// <summary>A label can have versions without a value, see section 15.1. Nobody can prove a value for them.</summary>
        [Fact]
        public void Credential_NeedsAValue()
        {
            _network.Update(_alice, "alice", "key");
            Wait(30);
            LabelData label = _network.Log.GetOrCreateLabel("alice");
            label.Versions[0] = label.Versions[0] with { Value = null };
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredential("alice").ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.Answer(Value(_bob.CreateSearchRequest("alice"))).ErrorCode);
        }

        /// <summary>
        /// Bob monitors version 0, and this has led him to the entry to which the log adds a wrong version 1. Then he searches, and gets the wrong key. The log takes it back before Alice can see it.
        /// </summary>
        [Fact]
        public void NewVersion_AtAnEntryThatIsMonitoredAlready_CannotBeTakenBack()
        {
            for (int offset = 0; offset < 16; offset++)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                TransparencyNetwork network = test._network;
                test.Wait(31);
                for (int i = 0; i < offset; i++)
                {
                    Value(network.Log.Refresh());
                }

                network.Update(test._alice, "alice", "key");
                PrefixNode honest = network.Log.Data.CurrentPrefixTree!;
                network.Search(test._bob, "alice");
                network.Now += TimeSpan.FromMinutes(1);
                Value(network.Log.Publish([new("alice", Bytes("wrong key"))]));
                network.Monitor(test._bob, "alice");
                Assert.True(network.Search(test._bob, "alice").RequiresMonitoring);
                TransparencyRequest request = Value(test._bob.CreateMonitorRequest("alice"));
                Assert.Contains(1u, request.Entries.Select(entry => entry.Version));

                // The log still knows the version, but the new entries do not have it.
                bool isNoticed = false;
                for (int hour = 0; hour < 60 && !isNoticed && test._bob.MonitoredLabels.Count > 0; hour++)
                {
                    network.Now += TimeSpan.FromHours(1);
                    network.Log.Data.Append((ulong)network.Now.ToUnixTimeMilliseconds(), honest);
                    request = Value(test._bob.CreateMonitorRequest("alice"));
                    isNoticed = test._bob.ProcessMonitorResponse(request, network.Send(request)).ErrorCode == CryptoErrorCode.AuthenticationFailed;
                }

                Assert.True(isNoticed, $"Offset {offset}");
            }
        }

        /// <summary>
        /// The log is honest, but somebody has changed one byte of a search for an old version, which nothing has proven. Monitoring notices it later. This is one alarm, and not one for every day.
        /// </summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ChangedSearch_CausesOneAlarm(bool isChanged)
        {
            Wait(33);
            _network.Update(_alice, "alice", [.. Enumerable.Range(0, 8).Select(i => $"key {i}")]);
            Value(_network.Log.Refresh());
            TransparencyRequest request = Value(_bob.CreateSearchRequest("alice", 6));
            SearchResponse answer = SearchResponse.Read(new WireReader(_network.Send(request)), _bob.Configuration, hasVersion: false);
            Assert.Equal([0u, 1u, 3u, 7u, 5u, 6u], BinaryLadder.GetVersions(6));
            if (isChanged)
            {
                answer.BinaryLadder[4].Commitment![0] ^= 1;
            }

            Assert.True(Value(_bob.ProcessSearchResponse(request, WireWriter.Write(writer => answer.Write(writer, _bob.Configuration)))).RequiresMonitoring);
            int alarms = 0;
            for (int day = 0; day < 10 && _bob.MonitoredLabels.Count > 0; day++)
            {
                Wait(24);
                request = Value(_bob.CreateMonitorRequest("alice"));
                alarms += _bob.ProcessMonitorResponse(request, _network.Send(request)).ErrorCode == CryptoErrorCode.AuthenticationFailed ? 1 : 0;
                _network.Search(_bob, "alice");
            }

            Assert.Equal(isChanged ? 1 : 0, alarms);
            Assert.Empty(_bob.MonitoredLabels);
        }

        [Fact]
        public void CompareDistinguishedHead_NeedsSomethingToCompare()
        {
            byte[] empty = _bob.ExportDistinguishedHead();
            Assert.Equal(CryptoErrorCode.General, _alice.CompareDistinguishedHead(empty).ErrorCode);
            Wait(30);
            _network.UpdateDistinguished(_alice);
            Assert.Equal(CryptoErrorCode.General, _alice.CompareDistinguishedHead(empty).ErrorCode);
            Assert.Equal(CryptoErrorCode.General, _bob.CompareDistinguishedHead(_alice.ExportDistinguishedHead()).ErrorCode);
            _network.UpdateDistinguished(_bob);
            Assert.True(Value(_bob.CompareDistinguishedHead(_alice.ExportDistinguishedHead())) > 0);
        }

        /// <summary>Section 10.1: entries whose lifetime is over must not count as recent. Otherwise a stolen key that was replaced would be accepted much longer.</summary>
        [Fact]
        public void ExpiredEntries_ConfirmNothing()
        {
            ClientStateTests test = new(new TransparencyNetwork(new TransparencyLogOptions { MaximumLifetime = TimeSpan.FromHours(48) }));
            test._network.Update(test._alice, "alice", "stolen key");
            test.Wait(30);
            test._network.UpdateDistinguished(test._bob);
            byte[] old = Value(test._network.Log.CreateCredential("alice"));
            DateTimeOffset time = Value(test._bob.VerifyCredential(old)).AsOf;
            Assert.InRange(time, test._network.Now.AddDays(-1), test._network.Now);

            // It ends with the clock, also when the client has not asked the log in the meantime.
            test._network.Now = time.AddHours(48).AddMilliseconds(-1);
            Assert.True(Value(test._bob.VerifyCredential(old)).IsConfirmed);
            test._network.Now = time.AddHours(48);
            Assert.Equal(CryptoErrorCode.General, test._bob.VerifyCredential(old).ErrorCode);
            test.Wait(24 * 9);
            test._network.UpdateDistinguished(test._bob);
            ulong oldest = test._bob.DistinguishedPositions[0];
            Assert.True(test._network.Log.Data.GetEntry(oldest).Timestamp > (ulong)test._network.Now.AddHours(-48).ToUnixTimeMilliseconds());
            Assert.Equal(CryptoErrorCode.General, test._bob.VerifyCredential(old).ErrorCode);
        }

        /// <summary>The log takes back a version that Bob monitors. He does not have to wait for the next monitoring to notice it.</summary>
        [Fact]
        public void Search_ThatFindsLessThanBefore_IsRejected()
        {
            _network.Update(_alice, "alice", "stolen key");
            PrefixNode old = _network.Log.Data.CurrentPrefixTree!;
            Wait(30);
            _network.Update(_alice, "alice", "new key");
            Assert.Equal(1u, _network.Search(_bob, "alice").Version);
            LabelData label = _network.Log.GetOrCreateLabel("alice");
            label.Versions.RemoveAt(1);
            for (int i = 0; i < 5; i++)
            {
                _network.Now += TimeSpan.FromHours(1);
                _network.Log.Data.Append((ulong)_network.Now.ToUnixTimeMilliseconds(), old);
                CryptoResult<TransparencySearchResult> result = _network.TrySearch(_bob, "alice");
                AssertDishonest(result);
            }

            // Looking for an old version on purpose is something else.
            Assert.Equal(0u, _network.Search(_bob, "alice", 0).Version);
            Assert.Equal(["alice"], _bob.MonitoredLabels);
        }

        /// <summary>The log shows an entry to Bob that the auditor has not seen, and drops it afterwards.</summary>
        [Fact]
        public void EntryWithoutAnAuditor_IsNotHidden()
        {
            ClientStateTests test = new(new TransparencyNetwork(mode: TransparencyDeploymentMode.ThirdPartyAuditing));
            TransparencyNetwork network = test._network;
            network.Update(test._alice, "alice", "key");
            test.Wait(30);
            Assert.False(network.Search(test._bob, "alice").RequiresAudit);
            TransparencyNetwork fork = new(network);
            Value(fork.Log.Publish([new("alice", Bytes("wrong key"))]));
            TransparencyRequest request = Value(test._bob.CreateSearchRequest("alice"));
            TransparencySearchResult found = Value(test._bob.ProcessSearchResponse(request, Value(fork.Log.Answer(request))));
            Assert.Equal(Bytes("wrong key"), found.Value);
            Assert.Equal((true, false), (found.RequiresAudit, found.RequiresMonitoring));

            // Bob does what the result says.
            test.Wait(30);
            AssertDishonest(network.TrySearch(test._bob, "alice"));
        }

        /// <summary>
        /// The log is honest, but somebody on the way changes one answer. When the version is in a distinguished entry already, nothing proves it yet, and the client accepts it. As soon as the log
        /// has to prove it, the client notices the lie, goes back, and gets the right version.
        /// </summary>
        [Fact]
        public void ChangedUpdate_DoesNotPoisonTheOwner()
        {
            int accepted = 0;
            for (int hours = 1; hours < 80 && accepted < 2; hours++)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                test._network.Update(test._alice, "alice", "key 0");
                test.Wait(hours);
                Value(test._network.Log.Publish([new("alice", Bytes("key 1"))]));
                test.Wait(26);
                TransparencyRequest request = Value(test._alice.CreateUpdateRequest("alice"));
                UpdateResponse answer = UpdateResponse.Read(new WireReader(test._network.Send(request)), test._alice.Configuration);
                byte[] changed = WireWriter.Write(writer => (answer with { Values = [Bytes("harmless")] }).Write(writer, test._alice.Configuration));
                CryptoResult<TransparencyUpdateResult> update = test._alice.ProcessUpdateResponse(request, changed);
                if (update.IsFailure)
                {
                    AssertDishonest(update);
                    continue;
                }

                accepted++;
                Assert.False(update.Value.IsProven);
                TransparencyClient alice = test._network.Restart(test._alice);
                uint newest = 1;
                if (accepted % 2 == 0)
                {
                    // Another new version comes first. Its proof does not mention the earlier one.
                    Value(test._network.Log.Publish([new("alice", Bytes("key 2"))]));
                    Assert.Equal(++newest, Assert.Single(test._network.Update(alice, "alice").Versions).Version);
                }

                CryptoResult<bool> monitored;
                do
                {
                    request = Value(alice.CreateOwnerMonitorRequest("alice"));
                    monitored = alice.ProcessOwnerMonitorResponse(request, test._network.Send(request));
                }
                while (monitored.IsSuccess && !monitored.Value);

                AssertDishonest(monitored);

                // It also forgets earlier versions that nothing has proven. The log tells them again.
                TransparencyVersion version;
                do
                {
                    version = Assert.Single(test._network.Update(alice, "alice").Versions);
                    Assert.Equal(Bytes($"key {version.Version}"), version.Value);
                }
                while (version.Version < newest);

                CheckAll(test._network, alice);
                test.Wait(30);
                CheckAll(test._network, alice);

                // Everything is proven, so there is no way back. This changes the signature of the log.
                test.Wait(1);
                request = Value(alice.CreateOwnerMonitorRequest("alice"));
                byte[] state = alice.Export();
                byte[] proof = test._network.Send(request);
                proof[20] ^= 1;
                AssertDishonest(alice.ProcessOwnerMonitorResponse(request, proof));
                Assert.Equal(state, alice.Export());
            }

            Assert.Equal(2, accepted);

            static void CheckAll(TransparencyNetwork network, TransparencyClient client)
            {
                while (!network.MonitorOwned(client, "alice"))
                {
                    TransparencyRequest request = Value(client.CreateUpdateRequest("alice"));
                    CryptoResult<byte[]> answer = network.Log.AnswerOwner(request);
                    if (answer.IsSuccess)
                    {
                        Value(client.ProcessUpdateResponse(request, answer.Value));
                    }
                }
            }
        }

        /// <summary>A thief changes the key of Alice hundreds of times. One request cannot mention all versions that she has to monitor.</summary>
        [Fact]
        public void ManyVersions_CanBeMonitored()
        {
            const int Count = 300;
            Wait(30);
            for (int i = 0; i < Count; i++)
            {
                _network.Now += TimeSpan.FromSeconds(1);
                Value(_network.Log.Publish([new("alice", Bytes($"wrong {i}"))]));
                Value(_network.Log.Refresh());
            }

            for (int i = 0; i < Count; i++)
            {
                Assert.Equal((uint)i, Assert.Single(_network.Update(_alice, "alice").Versions).Version);
            }

            MonitorAll();
            TransparencyRequest request = Value(_alice.CreateOwnerMonitorRequest("alice"));
            Assert.InRange(request.Entries.Length, 50, 200);
            for (int day = 0; day < 3; day++)
            {
                MonitorAll();
                Wait(24);
            }

            MonitorAll();
            Assert.Empty(Value(_alice.CreateOwnerMonitorRequest("alice")).Entries);
        }

        /// <summary>
        /// A label changes often in a log that grows fast, so that the entries have little in common. An answer can only contain 255 proofs and timestamps, and has to be possible nevertheless, for the
        /// owner as well as for a contact who has searched every version.
        /// </summary>
        [Theory]
        [InlineData(300, 1)]
        [InlineData(80, 16)]
        [InlineData(45, 64)]
        [InlineData(30, 256)]
        public void ManyEntries_FitIntoOneAnswer(int count, int distance)
        {
            Wait(31);
            _network.UpdateDistinguished(_bob);
            for (int i = 0; i < count; i++)
            {
                _network.Now += TimeSpan.FromMinutes(2);
                _network.Update(_alice, "alice", $"key {i}");
                _network.Search(_bob, "alice");
                for (int j = 1; j < distance; j++)
                {
                    Value(_network.Log.Refresh());
                }
            }

            int requests = 0;
            for (int day = 0; day < 4; day++)
            {
                MonitorAll();
                for (int i = 0; i < 20 && _bob.MonitoredLabels.Count > 0; i++)
                {
                    _network.Monitor(_bob, "alice");
                    requests++;
                }

                Wait(24);
            }

            MonitorAll();
            Assert.Empty(Value(_alice.CreateOwnerMonitorRequest("alice")).Entries);
            Assert.Empty(_bob.MonitoredLabels);
            Assert.InRange(requests, 1, 60);
        }

        [Fact]
        public void LargeMap_IsCheckedInParts()
        {
            Wait(31);
            for (int i = 0; i < 300; i++)
            {
                _network.Now += TimeSpan.FromMinutes(2);
                _network.Update(_alice, "alice", $"key {i}");
            }

            Value(_network.Log.Refresh());
            MonitorAll();
            uint greatest = 0;
            bool isComplete = false;
            for (int i = 0; !isComplete; i++)
            {
                Assert.True(i < 5);
                TransparencyRequest request = Value(_alice.CreateOwnerMonitorRequest("alice"));
                Assert.InRange(request.Entries.Length, 20, 200);
                Assert.True(request.Entries[^1].Version > greatest);
                greatest = request.Entries[^1].Version;
                isComplete = Value(_alice.ProcessOwnerMonitorResponse(request, _network.Send(request)));
                Assert.Equal(greatest == 299, isComplete);
            }
        }

        /// <summary>
        /// Somebody on the way changes the position of a new version to a later one. When the entry before that is distinguished, the proof does not show the difference. The client notices it with the
        /// next answer, goes back, and is not locked out of its own label.
        /// </summary>
        [Fact]
        public void ChangedPosition_DoesNotPoisonTheOwner()
        {
            int accepted = 0;
            for (int hours = 1; hours < 40; hours += 3)
            {
                ClientStateTests test = new(new TransparencyNetwork());
                TransparencyNetwork network = test._network;
                network.Update(test._alice, "alice", "key 0");
                test.Wait(30);
                test.MonitorAll();
                test.Wait(hours);
                Value(network.Log.Publish([new("alice", Bytes("key 1"))]));
                ulong real = network.Log.Size - 1;
                test.Wait(40);
                TransparencyRequest request = Value(test._alice.CreateUpdateRequest("alice"));
                UpdateResponse answer = UpdateResponse.Read(new WireReader(network.Send(request)), test._alice.Configuration);
                LabelData label = network.Log.GetOrCreateLabel("alice");
                for (ulong position = real + 1; position < network.Log.Size; position++)
                {
                    CombinedTreeProver prover = new(network.Log.Configuration, network.Log.Data, request.Last, label.GetKey, (entry, version) => label.GetGreatestVersion(entry) >= version);
                    prover.UpdateView();
                    try
                    {
                        prover.VerifyUpdate(position, 0, 1, 1, _ => 0);
                    }
                    catch (TransparencyException)
                    {
                        continue;
                    }

                    TransparencyClient alice = network.Restart(test._alice);
                    UpdateResponse changed = answer with { Position = position, Proof = prover.ToProof(null) };
                    CryptoResult<TransparencyUpdateResult> update = alice.ProcessUpdateResponse(request, WireWriter.Write(writer => changed.Write(writer, alice.Configuration)));
                    if (update.IsFailure)
                    {
                        AssertDishonest(update);
                        continue;
                    }

                    accepted++;
                    Assert.False(update.Value.IsProven);
                    byte[] state = alice.Export();
                    alice = network.Restart(alice);
                    Assert.Equal(state, alice.Export());
                    Assert.True(CheckLog(network, alice) == 1, $"Added at {real}, claimed {position}");
                    test.Wait(24);
                    Assert.Equal(0, CheckLog(network, alice));
                    Assert.True(network.Update(alice, "alice", "key 2").IsOwnUpdate);
                    Assert.Equal(0, CheckLog(network, alice));
                    break;
                }
            }

            Assert.True(accepted > 2);

            // Returns the number of errors until everything is checked.
            static int CheckLog(TransparencyNetwork network, TransparencyClient client)
            {
                int errors = 0;
                for (int i = 0; i < 20; i++)
                {
                    TransparencyRequest request = Value(client.CreateUpdateRequest("alice"));
                    if (network.Log.AnswerOwner(request) is { IsSuccess: true } news)
                    {
                        Value(client.ProcessUpdateResponse(request, news.Value));
                    }

                    request = Value(client.CreateOwnerMonitorRequest("alice"));
                    CryptoResult<bool> monitored = client.ProcessOwnerMonitorResponse(request, network.Send(request));
                    if (monitored.IsSuccess && monitored.Value)
                    {
                        return errors;
                    }

                    errors += monitored.IsFailure ? 1 : 0;
                }

                return int.MaxValue;
            }
        }

        [Fact]
        public void MonitoringMap_KeepsWhatWasNotChecked()
        {
            LabelState state = new() { Map = { [1] = 0, [5] = 1, [9] = 3 } };
            state.Replace([1], [new MonitoredVersion(9, 0, null)]);
            Assert.Equal([(5ul, 1u), (9ul, 3u)], state.Map.Select(entry => (entry.Key, entry.Value)));

            // An entry that says less than an earlier one is not needed any more.
            LabelState other = new() { Map = { [1] = 0, [5] = 1, [9] = 3 } };
            other.Replace([1], [new MonitoredVersion(7, 0, null)]);
            Assert.Equal([(5ul, 1u), (9ul, 3u)], other.Map.Select(entry => (entry.Key, entry.Value)));
            other.Watch(3, 4);
            Assert.Equal([(3ul, 4u)], other.Map.Select(entry => (entry.Key, entry.Value)));
            state.Replace([5], [new MonitoredVersion(7, 1, null)]);
            Assert.Equal([(7ul, 1u), (9ul, 3u)], state.Map.Select(entry => (entry.Key, entry.Value)));
            state.Replace([7, 9], []);
            Assert.Empty(state.Map);
        }

        /// <summary>The log has stored the key, but its answer got lost. This is no reason to warn Alice about somebody else.</summary>
        [Fact]
        public void LostAnswer_DoesNotLookLikeAStranger()
        {
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice", Bytes("key")));
            _network.Send(request);
            TransparencyUpdateResult result = _network.Update(_alice, "alice", "key");
            Assert.Equal((true, 0u), (result.IsOwnUpdate, Assert.Single(result.Versions).Version));
            _network.Send(Value(_alice.CreateUpdateRequest("alice", Bytes("key"))));
            Assert.False(_network.Update(_alice, "alice", "another key").IsOwnUpdate);
        }

        /// <summary>The answer names more versions than it can prove. Checking all of their keys would take many seconds, so this comes later.</summary>
        [Fact]
        public void OwnerInit_ChecksTheNumberOfVersionsFirst()
        {
            TransparencyRequest request = Value(_bob.CreateOwnerInitRequest("alice"));
            OwnerInitResponse answer = OwnerInitResponse.Read(new WireReader(_network.Send(request)), _bob.Configuration);
            uint[] versions = [.. Enumerable.Range(0, 255).Select(i => uint.MaxValue - (16_000_000u * (uint)i))];
            BinaryLadderStep[] steps = [.. versions.SelectMany(BinaryLadder.GetVersions).Append(0u).Distinct().Take(255).Select(_ => new BinaryLadderStep(answer.BinaryLadder[0].Proof, null))];
            CryptoResult<long> result = _bob.ProcessOwnerInitResponse(request, WireWriter.Write((answer with { GreatestVersions = versions, BinaryLadder = steps }).Write));
            AssertDishonest(result);
            Assert.Contains("does not prove", result.Error, StringComparison.Ordinal);
        }

        [Fact]
        public void AuditedLog_StoresNothingThatItCannotAnswer()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyAuditing);
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            TransparencyLog restarted = Value(TransparencyLog.Import(
                network.Log.ExportKeys(), Enumerable.Range(0, (int)network.Log.Size).Select(position => network.Log.ExportEntry((ulong)position)), () => network.Now));
            ulong size = restarted.Size;
            TransparencyRequest request = Value(alice.CreateUpdateRequest("alice", Bytes("key")));
            Assert.Equal(CryptoErrorCode.InvalidArgument, restarted.AnswerOwner(request).ErrorCode);
            Assert.Equal(size, restarted.Size);
            Value(restarted.SetAuditorTreeHead(network.AuditorHead!));
            Assert.True(Value(alice.ProcessUpdateResponse(request, Value(restarted.AnswerOwner(request)))).IsOwnUpdate);
        }

        [Fact]
        public void Log_WithAWrongKeyOfAThirdParty_IsNotCreated()
        {
            using AsymmetricKeyPair ed25519 = Value(TransparencyAuditor.GenerateKeyPair(TransparencyCipherSuite.Ed25519));
            using AsymmetricKeyPair p256 = Value(TransparencyAuditor.GenerateKeyPair(TransparencyCipherSuite.P256));
            foreach ((TransparencyCipherSuite suite, byte[] key, byte[] right) in ((TransparencyCipherSuite, byte[], byte[])[])
            [
                (TransparencyCipherSuite.P256, ed25519.PublicKey, p256.PublicKey),
                (TransparencyCipherSuite.P256, [4, .. new byte[64]], p256.PublicKey),
                (TransparencyCipherSuite.P256, new byte[3], p256.PublicKey),
                (TransparencyCipherSuite.Ed25519, p256.PublicKey, ed25519.PublicKey),
                (TransparencyCipherSuite.Ed25519, [1, .. new byte[31]], ed25519.PublicKey),
            ])
            {
                Assert.True(TransparencyLog.Create(new TransparencyLogOptions { CipherSuite = suite, AuditorPublicKey = key }).IsFailure);
                Assert.True(TransparencyLog.Create(new TransparencyLogOptions { CipherSuite = suite, ServiceOperatorPublicKey = key }).IsFailure);
                Assert.True(TransparencyLog.Create(new TransparencyLogOptions { CipherSuite = suite, AuditorPublicKey = right }).IsSuccess);
                TransparencyLog log = Value(TransparencyLog.Create(new TransparencyLogOptions { CipherSuite = suite, ServiceOperatorPublicKey = right }));
                Assert.Throws<ArgumentException>(() => new TransparencyServiceOperator(log.Configuration, new byte[5]));
            }
        }

        [Fact]
        public void HugeValues_AreRefused()
        {
            ulong size = _network.Log.Size;
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice", new byte[65537]));
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.AnswerOwner(request).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.Publish([new("alice", new byte[65537])]).ErrorCode);
            Assert.Equal(size, _network.Log.Size);
            request = Value(_alice.CreateUpdateRequest("alice", new byte[65536]));
            Assert.True(Value(_alice.ProcessUpdateResponse(request, _network.Send(request))).IsOwnUpdate);
        }

        /// <summary>A position outside of the log comes only from a damaged state. It must not lead to an endless loop.</summary>
        [Fact]
        public void PositionOutsideOfTheLog_IsNotDistinguished()
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.Zero });
            CombinedTreeProver tree = new(network.Log.Configuration, network.Log.Data, null, _ => [], (_, _) => false);
            Assert.True(tree.IsDistinguished(network.Log.Size - 1));
            Assert.False(tree.IsDistinguished(network.Log.Size));
            Assert.False(tree.IsDistinguished(network.Log.Size + 4));
        }

        private static void AssertDishonest<T>(CryptoResult<T> result)
        {
            Assert.True(result.IsFailure);
            Assert.True(result.ErrorCode == CryptoErrorCode.AuthenticationFailed, $"{result.ErrorCode}: {result.Error}");
        }

        private void MonitorAll()
        {
            for (int i = 0; !_network.MonitorOwned(_alice, "alice"); i++)
            {
                Assert.True(i < 50, "Monitoring does not make progress.");
            }
        }

        private void Wait(int hours)
        {
            for (; hours > 0; hours--)
            {
                _network.Now += TimeSpan.FromHours(1);
                Value(_network.Log.Refresh());
            }

            if (_network.Log.Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                _network.Audit();
            }
        }
    }
}
