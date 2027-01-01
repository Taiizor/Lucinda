// <copyright file="MisbindingTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Mallory does not have the private keys of Bob, but his public ones. She puts his device into the signed list of her own account, or uploads his public keys under her name. Nobody may
    /// take a message of Bob for one of hers, and Bob may not accept a message that was meant for her.
    /// </summary>
    public sealed class MisbindingTests : IDisposable
    {
        private readonly AccountNetwork _network = new();
        private readonly AccountMessaging _alice;
        private readonly AccountMessaging _bob;
        private readonly AccountMessaging _mallory;

        public MisbindingTests()
        {
            _alice = _network.CreateAccount("alice");
            _bob = _network.CreateAccount("bob");
            _mallory = _network.CreateAccount("mallory");
        }

        public void Dispose()
        {
            _network.Dispose();
        }

        /// <summary>Everything that Mallory does is allowed by the API, except for the list itself.</summary>
        [Fact]
        public void MessageForMallory_IsRejectedByBob()
        {
            _alice.SetDevices("mallory", Claim(_bob)).Ok();
            _alice.InitializeSession("mallory", _bob.DeviceId, _network.BundleOf("bob", 1)).Ok();
            byte[] message = MessageFor(_alice.Send("mallory", "I accept your offer"u8.ToArray()).Ok(), "mallory", _bob.DeviceId);

            _bob.IdentifySender(message).Fails(CryptoErrorCode.AuthenticationFailed);
            _bob.Receive(message).Fails(CryptoErrorCode.AuthenticationFailed);
            _network.Introduce(_bob, "alice", withSessions: false);
            _bob.Receive(message).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Empty(_bob.Messaging.ListPeers());
        }

        /// <summary>The second message of Bob has no device list, because Alice has the latest one. His identity is then in two lists that Alice knows.</summary>
        [Fact]
        public void MessageOfBob_IsNotAttributedToMallory()
        {
            _alice.SetDevices("mallory", Claim(_bob)).Ok();
            _network.Introduce(_alice, "bob");
            _network.Send(_alice, "bob", "hello");
            _network.ReceiveOne(_bob);
            _network.Send(_bob, "alice", "hi");
            Assert.Equal("bob", _network.ReceiveOne(_alice).Sender.Contact);

            _bob.InitializeSession("alice", _network.Id("alice", 1), _network.BundleOf("alice", 1)).Ok();
            byte[] message = MessageFor(_bob.Send("alice", "a secret"u8.ToArray()).Ok(), "alice", _network.Id("alice", 1));
            Assert.Null(_alice.IdentifySender(message).Ok().Devices);
            Assert.Equal(_network.Device("bob", 1), _alice.IdentifySender(message).Ok().Sender);
            Assert.Equal(_network.Device("bob", 1), _alice.Receive(message).Ok().Sender);
        }

        /// <summary>A message of Bob in a session that Alice has started with "Mallory" does not exist, because Bob never accepts the session.</summary>
        [Fact]
        public void Session_WithMalloryNeverReachesBob()
        {
            _network.Introduce(_bob, "alice", withSessions: false);
            _alice.SetDevices("mallory", Claim(_bob)).Ok();
            _alice.InitializeSession("mallory", _network.Id("mallory", 1), _network.BundleOf("mallory", 1)).Ok();
            _alice.InitializeSession("mallory", _bob.DeviceId, _network.BundleOf("bob", 1)).Ok();
            AccountSendResult question = _alice.Send("mallory", "On Friday?"u8.ToArray()).Ok();
            _bob.Receive(MessageFor(question, "mallory", _bob.DeviceId)).Fails(CryptoErrorCode.AuthenticationFailed);
            _bob.Send("alice", "Yes"u8.ToArray()).Fails(CryptoErrorCode.NoSession);

            // The real device of Mallory gets it.
            Assert.Equal("On Friday?"u8.ToArray(), _mallory.Receive(MessageFor(question, "mallory", _network.Id("mallory", 1))).Ok().Data);
        }

        /// <summary>The same with a device of Alice herself. Copies between her own devices must not get lost.</summary>
        [Fact]
        public void OwnDevice_IsNotAttributedToMallory()
        {
            AccountMessaging laptop = _network.LinkDevice("alice", _alice);
            _network.Connect(_alice, null);
            laptop.Receive(_alice.Send(null, [1]).Ok().Messages.Single().Message).Ok();
            _network.Connect(laptop, null);
            _alice.Receive(laptop.Send(null, [2]).Ok().Messages.Single().Message).Ok();
            _alice.SetDevices("mallory", Claim(laptop)).Ok();

            laptop.InitializeSession(null, _alice.DeviceId, _network.BundleOf("alice", 1)).Ok();
            AccountMessage received = _alice.Receive(laptop.Send(null, [3]).Ok().Messages.Single().Message).Ok();
            Assert.Equal(new AccountDevice(null, laptop.DeviceId), received.Sender);
            Assert.Equal([3], received.Data);
        }

        /// <summary>Otherwise a list of Mallory with a huge version would tell Bob that Alice has his latest list already, and he would never send it.</summary>
        [Fact]
        public void KnownVersion_OfMalloryDoesNotCountForBob()
        {
            AccountMessaging stolen = _network.LinkDevice("bob", _bob);
            _network.Introduce(_alice, "bob");
            _network.Send(_alice, "bob", "hello");
            _network.ReceiveOne(_bob);
            _network.ReceiveOne(stolen);
            _network.Send(stolen, "alice", "x");
            _network.ReceiveOne(_alice);
            _alice.SetDevices("mallory", Claim(_bob, 1L << 60)).Ok();
            _alice.InitializeSession("mallory", _bob.DeviceId, _network.BundleOf("bob", 1)).Ok();
            byte[] forwarded = MessageFor(_alice.Send("mallory", [1]).Ok(), "mallory", _bob.DeviceId);

            _bob.RemoveDevice(_network.Id("bob", 2)).Ok();
            _bob.Receive(forwarded).Fails(CryptoErrorCode.AuthenticationFailed);
            byte[] message = MessageFor(_bob.Send("alice", "My laptop was stolen"u8.ToArray()).Ok(), "alice", _network.Id("alice", 1));
            Assert.True(_alice.Receive(message).Ok().DevicesChanged);
            Assert.Equal([_network.Device("bob", 1)], _alice.Send("bob", [1]).Ok().Messages.Select(sent => sent.Recipient));
        }

        /// <summary>Within a session every message names both accounts as well.</summary>
        [Fact]
        public async Task Session_OnlyAcceptsMessagesForItsAccounts()
        {
            _network.Introduce(_alice, "bob");
            _network.Send(_alice, "bob", "hello");
            _network.ReceiveOne(_bob);
            byte[] alice = _network.DevicesOf("alice").GetAccountFingerprint();
            byte[] bob = _network.DevicesOf("bob").GetAccountFingerprint();
            byte[] mallory = _network.DevicesOf("mallory").GetAccountFingerprint();
            foreach ((byte[] sender, byte[] recipient) in new[] { (bob, mallory), (mallory, alice), (alice, bob), (alice, alice), (bob, bob) })
            {
                byte[] message = await Send(sender, recipient);
                _alice.IdentifySender(message).Fails(CryptoErrorCode.AuthenticationFailed);
                _alice.Receive(message).Fails(CryptoErrorCode.AuthenticationFailed);
            }

            Assert.Equal([7], _alice.Receive(await Send(bob, alice)).Ok().Data);

            async Task<byte[]> Send(byte[] sender, byte[] recipient)
            {
                AccountContent content = new(AccountContent.Bind(_bob.Messaging.Suite, sender, recipient), new byte[16], null, null, AccountContentKind.Data, null, [7]);
                return (await _bob.Messaging.SendAccountContent(_alice.LocalAddress, content.ToBytes())).Ok();
            }
        }

        /// <summary>The certificate and the list of Bob are not secret. Mallory adds them to a message of her own.</summary>
        [Fact]
        public async Task Certificate_OfBobDoesNotNameMallory()
        {
            _network.Introduce(_mallory, "alice");
            _mallory.SenderCertificate = _bob.SenderCertificate;
            _mallory.InitializeSession("alice", _network.Id("alice", 1), _network.BundleOf("alice", 1)).Ok();
            byte[] binding = AccountContent.Bind(_alice.Messaging.Suite, _network.DevicesOf("bob").GetAccountFingerprint(), _network.DevicesOf("alice").GetAccountFingerprint());
            AccountContent content = new(binding, new byte[16], _network.DevicesOf("bob"), null, AccountContentKind.Data, null, [1]);
            byte[] message = (await _mallory.Messaging.SendAccountContent(_alice.LocalAddress, content.ToBytes())).Ok();
            _alice.IdentifySender(message).Fails(CryptoErrorCode.UnknownDevice);
            _alice.Receive(message).Fails(CryptoErrorCode.UnknownDevice);
            Assert.Empty(_alice.ListContacts());
        }

        [Fact]
        public void Certificate_NeedsAClaimOfTheOwner()
        {
            SenderCertificateIssuer issuer = new(provider: TestSetup.DefaultProvider);
            using AsymmetricKeyPair key = issuer.GenerateKeyPair().Ok();
            using MessagingUser user = new();
            PreKeyPublication publication = user.Messaging.CreatePreKeyPublication(0).Ok();
            NameClaim ofMallory = _mallory.ClaimName("mallory").Ok();
            Issue("mallory", ofMallory).Fails(CryptoErrorCode.AuthenticationFailed);
            Issue("mallory", _bob.ClaimName("bob").Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            Issue("bob", _bob.ClaimName("bob").Ok()).Ok();
            Issue("bob", null!).Fails(CryptoErrorCode.InvalidArgument);
            issuer.Issue("user", publication, ofMallory, key.PrivateKey, TimeSpan.FromDays(1)).Fails(CryptoErrorCode.AuthenticationFailed);
            issuer.Issue("other", publication, user.Messaging.ClaimName("user").Ok(), key.PrivateKey, TimeSpan.FromDays(1)).Fails(CryptoErrorCode.AuthenticationFailed);
            issuer.Issue("user", publication, user.Messaging.ClaimName("user").Ok(), key.PrivateKey, TimeSpan.FromDays(1)).Ok();

            CryptoResult<SenderCertificate> Issue(string name, NameClaim claim)
            {
                return issuer.Issue(name, _network.DevicesOf("bob"), claim, key.PrivateKey, TimeSpan.FromDays(1));
            }
        }

        [Fact]
        public async Task Claim_TiesTheNameToTheAccount()
        {
            _alice.SetDevices("mallory", _network.DevicesOf("bob"), _network.ClaimOf("bob")).Fails(CryptoErrorCode.AuthenticationFailed);
            _alice.SetDevices("mallory", _network.DevicesOf("bob"), _network.ClaimOf("mallory")).Fails(CryptoErrorCode.AuthenticationFailed);
            (await _alice.SetDevicesAsync("bob", _network.DevicesOf("mallory"), _network.ClaimOf("bob"), TestContext.Current.CancellationToken)).Fails(CryptoErrorCode.AuthenticationFailed);
            _alice.SetDevices("bob", _network.DevicesOf("bob"), null!).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Empty(_alice.ListContacts());
            Assert.True(_alice.SetDevices("bob", _network.DevicesOf("bob"), _network.ClaimOf("bob")).Ok());

            // Every byte counts.
            byte[] claim = _network.ClaimOf("bob").ToBytes();
            for (int i = 0; i < claim.Length; i += i < 40 ? 1 : 97)
            {
                byte[] changed = [.. claim];
                changed[i] ^= 1;
                CryptoResult<NameClaim> parsed = NameClaim.FromBytes(changed);
                Assert.True(parsed.IsFailure || _alice.SetDevices("bob", _network.DevicesOf("bob"), parsed.Value).IsFailure, $"Byte {i}");
            }

            NameClaim.FromBytes(null!).Fails(CryptoErrorCode.InvalidArgument);
            NameClaim.FromBytes([.. claim, 0]).Fails(CryptoErrorCode.InvalidFormat);
        }

        /// <summary>An identity consists of two keys, and only one of them signs. Mallory must not combine it with an agreement key of her own.</summary>
        [Fact]
        public void Claim_BelongsToTheWholeIdentity()
        {
            SuiteContext suite = _alice.Messaging.Suite;
            IdentityKeys bob = IdentityKeys.Generate(suite);
            PublicIdentity mixed = PublicIdentity.FromKeys(suite, IdentityKeys.Generate(suite).AgreementPublic, bob.SigningPublic);
            NameClaim claim = NameClaim.Create(suite, "bob", bob.Public.Digest, bob.SigningPrivate, DateTimeOffset.UtcNow);
            claim.Verify(suite, "bob", bob.Public.Digest, bob.SigningPublic);
            Assert.Throws<ProtocolException>(() => claim.Verify(suite, "bob", mixed.Digest, bob.SigningPublic));
        }

        [Fact]
        public void Claim_NeedsTheAccountKey()
        {
            AccountMessaging laptop = _network.LinkDevice("alice", _alice);
            laptop.ClaimName("alice").Fails(CryptoErrorCode.InvalidArgument);
            _alice.ClaimName(string.Empty).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Equal("alice", _alice.ClaimName("alice").Ok().UserId);
            Assert.InRange(_alice.ClaimName("alice").Ok().CreatedAt, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
        }

        private static byte[] MessageFor(AccountSendResult sent, string contact, uint deviceId)
        {
            return sent.Messages.Single(message => message.Recipient == new AccountDevice(contact, deviceId)).Message;
        }

        /// <summary>Returns a list of Mallory that contains a device of somebody else. Its identity is public.</summary>
        private DeviceList Claim(AccountMessaging victim, long? version = null)
        {
            byte[] identity = victim.GetDeviceList().Ok().Entries.Single(entry => entry.DeviceId == victim.DeviceId).IdentityDigest;
            return AccountNetwork.SignWith(_mallory, identity, version);
        }
    }
}
