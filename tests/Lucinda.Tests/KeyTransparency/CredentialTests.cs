// <copyright file="CredentialTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Trees;
using Lucinda.Protocol.Accounts;
using Lucinda.Providers;
using Lucinda.Tests.Messaging;
using System.Security.Cryptography;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>Proofs that users send to each other, section 14 of the draft.</summary>
    public class CredentialTests
    {
        public static readonly TheoryData<TransparencyDeploymentMode> Modes =
            [TransparencyDeploymentMode.ContactMonitoring, TransparencyDeploymentMode.ThirdPartyManagement, TransparencyDeploymentMode.ThirdPartyAuditing];

        private readonly TransparencyNetwork _network;
        private readonly TransparencyClient _alice;
        private readonly TransparencyClient _bob;

        public CredentialTests()
            : this(new TransparencyNetwork())
        {
        }

        private CredentialTests(TransparencyNetwork network)
        {
            _network = network;
            _alice = network.CreateClient();
            _bob = network.CreateClient();
            network.Own(_alice, "alice");
        }

        [Theory]
        [MemberData(nameof(Modes))]
        public void Credential_ForAnOldVersion_IsConfirmedImmediately(TransparencyDeploymentMode mode)
        {
            CredentialTests test = new(new TransparencyNetwork(mode: mode));
            test._network.Update(test._alice, "alice", "key 1");
            test.Wait(30);
            byte[] credential = Value(test._network.Log.CreateCredential("alice"));

            // Bob has to know the entry. The client does not ask for it, because this would tell the log who has written to Bob.
            Assert.Equal(CryptoErrorCode.General, test._bob.VerifyCredential(credential).ErrorCode);
            test._network.UpdateDistinguished(test._bob);
            TransparencyCredential result = Value(test._bob.VerifyCredential(credential));
            Assert.Equal(("alice", 0u, true), (result.Label, result.Version, result.IsConfirmed));
            Assert.Equal(Bytes("key 1"), result.Value);
            Assert.Empty(test._bob.PendingCredentials);
            Assert.Equal(CryptoErrorCode.InvalidArgument, test._network.Log.CreateCredentialUpdate(credential).ErrorCode);
        }

        [Theory]
        [MemberData(nameof(Modes))]
        public void Credential_ForANewVersion_IsConfirmedLater(TransparencyDeploymentMode mode)
        {
            CredentialTests test = new(new TransparencyNetwork(mode: mode));
            test._network.Update(test._alice, "alice", "key 1");
            test.Wait(30);
            test._network.Update(test._alice, "alice", "key 2");
            test._network.UpdateDistinguished(test._bob);
            byte[] credential = Value(test._network.Log.CreateCredential("alice"));
            byte[] state = test._bob.Export();
            TransparencyCredential result = Value(test._bob.VerifyCredential(credential));
            Assert.Equal((1u, false), (result.Version, result.IsConfirmed));
            Assert.Equal(Bytes("key 2"), result.Value);

            // The credential has no influence on what Bob knows about the log.
            TransparencyClient bob = test._network.Restart(test._bob);
            TransparencyPendingCredential pending = Assert.Single(bob.PendingCredentials);
            Assert.Equal(("alice", 1u, false), (pending.Label, pending.Version, pending.NeedsConfirmation));
            Assert.Equal(credential, pending.Data);
            Assert.Equal(CryptoErrorCode.InvalidArgument, test._network.Log.CreateCredentialUpdate(credential).ErrorCode);
            Assert.True(test._bob.RemovePendingCredential(credential));
            Assert.Equal(state, test._bob.Export());

            test.Wait(30);
            CryptoResult<byte[]> update = test._network.Log.CreateCredentialUpdate(credential);
            Assert.Equal(CryptoErrorCode.General, bob.ConfirmCredential(credential, [1]).ErrorCode);
            test._network.UpdateDistinguished(bob);
            pending = Assert.Single(bob.PendingCredentials);
            Assert.True(pending.NeedsConfirmation);
            byte[] changed = [.. Value(update)];
            changed[^1] ^= 1;
            Assert.Equal(CryptoErrorCode.AuthenticationFailed, bob.ConfirmCredential(credential, changed).ErrorCode);
            Assert.True(Value(bob.ConfirmCredential(credential, Value(update))));
            Assert.Empty(bob.PendingCredentials);
            Assert.Equal(CryptoErrorCode.InvalidArgument, bob.ConfirmCredential(credential, Value(update)).ErrorCode);
        }

        /// <summary>The entry with the version can become distinguished itself. Then nothing else is necessary, except when the credential comes from a fork.</summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Credential_WhoseEntryBecomesDistinguished_IsConfirmedByTheNextRequest(bool isForked)
        {
            Value(_network.Log.Refresh());
            _network.UpdateDistinguished(_bob);
            Assert.Equal([0ul, 1ul], _bob.DistinguishedPositions);
            _network.Now += TimeSpan.FromHours(1);
            Value(_network.Log.Refresh());
            Value(_network.Log.Refresh());
            TransparencyNetwork other = new(_network);
            foreach ((TransparencyNetwork side, string value) in ((TransparencyNetwork, string)[])[(_network, "key"), (other, "wrong key")])
            {
                Value(side.Log.Publish([new("alice", Bytes(value))]));
                Value(side.Log.Refresh());
                Value(side.Log.Refresh());
            }

            // Entry 4 has the version. Entry 5 above it is the first one that a search inspects, and lies between 3 and 7.
            byte[] credential = Value((isForked ? other : _network).Log.CreateCredential("alice", 1));
            Assert.False(Value(_bob.VerifyCredential(credential)).IsConfirmed);
            Assert.Single(_bob.PendingCredentials);
            _network.Now += TimeSpan.FromHours(30);
            Value(_network.Log.Refresh());
            Value(_network.Log.Refresh());
            _network.UpdateDistinguished(_bob);
            Assert.Contains(5ul, _bob.DistinguishedPositions);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredentialUpdate(credential).ErrorCode);
            if (!isForked)
            {
                Assert.Empty(_bob.PendingCredentials);
                return;
            }

            Assert.True(Assert.Single(_bob.PendingCredentials).NeedsConfirmation);
            CryptoResult<bool> result = _bob.ConfirmCredential(credential, WireWriter.Write(new CombinedTreeProof([], [], [], []).Write));
            AssertDishonest(result);
            Assert.Contains("another history", result.Error, StringComparison.Ordinal);
            Assert.True(Assert.Single(_bob.PendingCredentials).IsContradicted);
        }

        /// <summary>Those who were not online for some time know only older entries.</summary>
        [Fact]
        public void Credential_ForAnOlderEntry_CanBeVerifiedByMore()
        {
            _network.Update(_alice, "alice", "key 1");
            Wait(60);
            _network.UpdateDistinguished(_bob);
            ulong known = _bob.DistinguishedPositions[^1];
            Wait(60);
            Assert.Equal(CryptoErrorCode.General, _bob.VerifyCredential(Value(_network.Log.CreateCredential("alice"))).ErrorCode);
            Assert.True(Value(_bob.VerifyCredential(Value(_network.Log.CreateCredential("alice", known)))).IsConfirmed);
            _network.Update(_alice, "alice", "key 2");
            TransparencyCredential result = Value(_bob.VerifyCredential(Value(_network.Log.CreateCredential("alice", known))));
            Assert.Equal((1u, false), (result.Version, result.IsConfirmed));
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredential("alice", _network.Log.Size).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredential("alice", _network.Log.Size - 1).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidArgument, _network.Log.CreateCredential("nobody").ErrorCode);
        }

        /// <summary>The log creates a fork for a single credential, and hopes that nobody notices it.</summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Credential_FromAFork_IsNeverConfirmed(bool removesVersion)
        {
            _network.Update(_alice, "alice", "key 1");
            Wait(30);
            _network.UpdateDistinguished(_bob);
            TransparencyNetwork fork = new(_network);
            Value(fork.Log.Publish([new("alice", Bytes("wrong key"))]));
            Value(fork.Log.Refresh());
            byte[] credential = Value(fork.Log.CreateCredential("alice"));
            Assert.Equal(Bytes("wrong key"), Value(_bob.VerifyCredential(credential)).Value);

            // Everybody else sees the true side, and Bob as well.
            if (!removesVersion)
            {
                Value(_network.Log.Publish([new("alice", Bytes("key 2"))]));
            }

            Wait(30);
            for (int i = 0; i < 30; i++)
            {
                fork.Now += TimeSpan.FromHours(1);
                Value(fork.Log.Refresh());
            }

            _network.UpdateDistinguished(_bob);
            Assert.True(Assert.Single(_bob.PendingCredentials).NeedsConfirmation);
            AssertDishonest(_bob.ConfirmCredential(credential, Value(fork.Log.CreateCredentialUpdate(credential))));
            CryptoResult<byte[]> update = _network.Log.CreateCredentialUpdate(credential);
            Assert.Equal(!removesVersion, update.IsSuccess);
            if (update.IsSuccess)
            {
                AssertDishonest(_bob.ConfirmCredential(credential, update.Value));
            }

            // The credential stays as evidence.
            Assert.Equal(credential, Assert.Single(_bob.PendingCredentials).Data);
        }

        /// <summary>The wrong version is in the log for a short time only, so that the history has no fork.</summary>
        [Fact]
        public void Credential_ForAVersionThatDisappears_IsNeverConfirmed()
        {
            _network.Update(_alice, "alice", "key 1");
            Wait(30);
            _network.UpdateDistinguished(_bob);
            PrefixNode honest = _network.Log.Data.CurrentPrefixTree!;
            Value(_network.Log.Publish([new("alice", Bytes("wrong key"))]));
            byte[] credential = Value(_network.Log.CreateCredential("alice"));
            Assert.Equal(Bytes("wrong key"), Value(_bob.VerifyCredential(credential)).Value);
            for (int i = 0; i < 30; i++)
            {
                _network.Now += TimeSpan.FromHours(1);
                _network.Log.Data.Append((ulong)_network.Now.ToUnixTimeMilliseconds(), honest);
            }

            _network.UpdateDistinguished(_bob);
            AssertDishonest(_bob.ConfirmCredential(credential, Value(_network.Log.CreateCredentialUpdate(credential))));
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void Credential_WithAnyChangedByte_IsRejected(bool isProvisional)
        {
            _network.Update(_alice, "alice", "key 1");
            for (int i = 0; i < 30; i++)
            {
                // Two entries with the same content would prove the same, so that the position could change.
                _network.Now += TimeSpan.FromHours(1);
                Value(_network.Log.Publish([new("bob", RandomNumberGenerator.GetBytes(8))]));
            }

            if (isProvisional)
            {
                _network.Update(_alice, "alice", "key 2");
            }

            _network.UpdateDistinguished(_bob);
            byte[] credential = Value(_network.Log.CreateCredential("alice"));
            int step = OperatingSystem.IsBrowser() || OperatingSystem.IsAndroid() || OperatingSystem.IsIOS() ? 9 : 1;
            for (int i = RandomNumberGenerator.GetInt32(step); i < credential.Length; i += step)
            {
                byte[] changed = [.. credential];
                changed[i] ^= (byte)(1 << RandomNumberGenerator.GetInt32(8));
                Assert.True(_bob.VerifyCredential(changed).IsFailure, $"Byte {i} of {credential.Length}");
            }

            Assert.True(_bob.VerifyCredential(credential[..^1]).IsFailure);
            Assert.True(_bob.VerifyCredential([.. credential, 0]).IsFailure);
            Assert.Empty(_bob.PendingCredentials);
            Assert.Equal(!isProvisional, Value(_bob.VerifyCredential(credential)).IsConfirmed);
        }

        [Theory]
        [InlineData(0ul)]
        [InlineData(1ul)]
        [InlineData(1000ul)]
        [InlineData(ulong.MaxValue)]
        public void CreateCredentialUpdate_ForAnImpossibleCredential_Fails(ulong number)
        {
            _network.Update(_alice, "alice", "key 1");
            Wait(30);
            _network.Update(_alice, "alice", "key 2");
            Credential credential = Credential.Read(new WireReader(Value(_network.Log.CreateCredential("alice"))), _bob.Configuration);
            foreach (Credential changed in (Credential[])
            [
                credential with { Head = new TreeHead(number, []) },
                credential with { Position = number },
                credential with { Position = number, Head = new TreeHead(number, []) },
                credential with { Version = (uint)number + 1 },
            ])
            {
                CryptoResult<byte[]> update = _network.Log.CreateCredentialUpdate(WireWriter.Write(writer => changed.Write(writer, _bob.Configuration)));
                Assert.Equal(CryptoErrorCode.InvalidArgument, update.ErrorCode);
            }
        }

        /// <summary>A log that creates the wrong type of a credential, or one without anything new, hides something.</summary>
        [Fact]
        public void Credential_ThatIsNotNecessarilyProvisional_IsRejected()
        {
            _network.Update(_alice, "alice", "key 1");
            Wait(30);
            _network.UpdateDistinguished(_bob);
            ulong position = _bob.DistinguishedPositions[^1];
            Credential standard = Credential.Read(new WireReader(Value(_network.Log.CreateCredential("alice"))), _bob.Configuration);
            Assert.Equal(position, standard.Position);
            Value(_network.Log.Refresh());
            _network.Update(_alice, "alice", "key 2");
            Credential provisional = Credential.Read(new WireReader(Value(_network.Log.CreateCredential("alice"))), _bob.Configuration);

            // The log proves the old version with its newest state.
            Lucinda.KeyTransparency.Server.LabelData label = _network.Log.GetOrCreateLabel("alice");
            Lucinda.KeyTransparency.Server.CombinedTreeProver tree = new(
                _bob.Configuration, _network.Log.Data, position + 1, label.GetKey, (entry, version) => version == 0, provisional.Head!.Size - 1);
            tree.UpdateView();
            tree.SearchGreatest(0);
            AssertRejected("already", standard with { Distinguished = null, Head = new TreeHead(provisional.Head.Size - 1, provisional.Head.Signature), Search = tree.ToProof(null) });
            AssertRejected("newer entries", provisional with { Head = new TreeHead(position + 1, provisional.Head.Signature) });
            AssertRejected("signature", provisional with { Head = new TreeHead(provisional.Head.Size, new byte[64]) });
            AssertRejected("", provisional with { Distinguished = standard.Distinguished, Head = null, Search = null });

            void AssertRejected(string message, Credential credential)
            {
                CryptoResult<TransparencyCredential> result = _bob.VerifyCredential(WireWriter.Write(writer => credential.Write(writer, _bob.Configuration)));
                AssertDishonest(result);
                Assert.Contains(message, result.Error, StringComparison.Ordinal);
            }
        }

        /// <summary>
        /// Mallory writes to Bob in the name of Alice, and sends a credential. It is valid, but it is for her own name.
        /// </summary>
        [Fact]
        public void CredentialOfSomebodyElse_IsNotTakenForTheContact()
        {
            using AccountMessaging mallory = new(new SecureMessagingOptions { Suite = CipherSuite.ClassicalP384, CryptoProvider = TestSetup.DefaultProvider });
            using AccountMessaging bob = new(new SecureMessagingOptions { Suite = CipherSuite.ClassicalP384, CryptoProvider = TestSetup.DefaultProvider });
            mallory.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            DeviceList devices = mallory.GetDeviceList().Ok();
            Value(_network.Log.Publish([new("mallory", devices.GetTransparencyValue())]));
            Wait(30);
            _network.UpdateDistinguished(_bob);
            TransparencyCredential proven = Value(_bob.VerifyCredential(Value(_network.Log.CreateCredential("mallory"))));
            AssertDishonest(bob.SetProvenDevices("alice", devices, mallory.ClaimName("alice").Ok(), proven));
            Assert.Empty(bob.ListContacts());
            Assert.True(bob.SetProvenDevices("mallory", devices, mallory.ClaimName("mallory").Ok(), proven).Ok());
            Assert.Equal(CryptoErrorCode.InvalidArgument, bob.SetProvenDevices("mallory", devices, mallory.ClaimName("mallory").Ok(), (TransparencyCredential)null!).ErrorCode);
        }

        /// <summary>From a user name to an account that can receive messages, without comparing safety numbers.</summary>
        [Fact]
        public void Accounts_AreVerifiedWithTheLog()
        {
            using AccountMessaging alice = CreateAccount();
            using AccountMessaging stranger = CreateAccount();
            using AccountMessaging bob = CreateAccount();
            DeviceList devices = alice.GetDeviceList().Ok();
            TransparencyRequest request = Value(_alice.CreateUpdateRequest("alice", devices.GetTransparencyValue()));
            Assert.True(Value(_alice.ProcessUpdateResponse(request, _network.Send(request))).IsOwnUpdate);

            TransparencySearchResult proven = _network.Search(_bob, "alice");
            Assert.Equal(65, proven.Value.Length);
            CryptoResult<bool> result = bob.SetProvenDevices("alice", stranger.GetDeviceList().Ok(), stranger.ClaimName("alice").Ok(), proven);
            AssertDishonest(result);
            Assert.Empty(bob.ListContacts());

            // Mallory publishes the value of Alice under her own name. The log contains it, but Alice never claimed this name.
            NameClaim claim = alice.ClaimName("alice").Ok();
            TransparencyClient mallory = _network.CreateClient();
            _network.Own(mallory, "mallory");
            request = Value(mallory.CreateUpdateRequest("mallory", devices.GetTransparencyValue()));
            Assert.True(Value(mallory.ProcessUpdateResponse(request, _network.Send(request))).IsOwnUpdate);
            TransparencySearchResult forMallory = _network.Search(_bob, "mallory");
            Assert.Equal(proven.Value, forMallory.Value);
            AssertDishonest(bob.SetProvenDevices("mallory", devices, claim, forMallory));

            // She cannot use the proof for her own name in the name of Alice either, and not with a claim that she signs herself.
            AssertDishonest(bob.SetProvenDevices("alice", devices, claim, forMallory));
            AssertDishonest(bob.SetProvenDevices("mallory", devices, claim, proven));
            Assert.Equal(CryptoErrorCode.InvalidArgument, bob.SetProvenDevices("alice", devices, claim, (TransparencySearchResult)null!).ErrorCode);
            Assert.Equal(CryptoErrorCode.AuthenticationFailed, bob.SetProvenDevices("alice", devices, stranger.ClaimName("alice").Ok(), proven).ErrorCode);
            Assert.Empty(bob.ListContacts());
            Assert.True(bob.SetProvenDevices("alice", devices, claim, proven).Ok());

            // The value does not change with a new device, but with a new account.
            using AccountMessaging tablet = new(Options());
            tablet.CompleteLink(alice.AddDevice(tablet.CreateLinkRequest().Ok()).Ok()).Ok();
            Assert.Equal(2, alice.GetDeviceList().Ok().Devices.Count);
            Assert.Equal(proven.Value, alice.GetDeviceList().Ok().GetTransparencyValue());
            Assert.NotEqual(proven.Value, stranger.GetDeviceList().Ok().GetTransparencyValue());
            Value(_network.Log.Publish([new("alice", stranger.GetDeviceList().Ok().GetTransparencyValue())]));
            Assert.Equal(
                CryptoErrorCode.IdentityChanged,
                bob.SetProvenDevices("alice", stranger.GetDeviceList().Ok(), stranger.ClaimName("alice").Ok(), _network.Search(_bob, "alice")).ErrorCode);

            static AccountMessaging CreateAccount()
            {
                AccountMessaging account = new(Options());
                account.CreateAccount().Ok();
                return account;
            }

            static SecureMessagingOptions Options()
            {
                return new SecureMessagingOptions { Suite = CipherSuite.ClassicalP384, CryptoProvider = TestSetup.DefaultProvider };
            }
        }

        private static void AssertDishonest<T>(CryptoResult<T> result)
        {
            Assert.True(result.IsFailure);
            Assert.True(result.ErrorCode == CryptoErrorCode.AuthenticationFailed, $"{result.ErrorCode}: {result.Error}");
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
