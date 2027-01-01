// <copyright file="DeviceChangeTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>A device that was removed stays removed, whatever a server, an old list, a crash or a stolen device do.</summary>
    public class DeviceChangeTests
    {
        /// <summary>The server never tells the tablet that the phone has removed a stolen device. Later the tablet signs a list that still contains it.</summary>
        [Fact]
        public void RemovedDevice_DoesNotComeBackWithTheListOfAnotherManager()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");

            phone.RemoveDevice(stolen.DeviceId).Ok();
            Assert.True(bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok());
            Wait(phone);
            AccountMessaging browser = Link(network, tablet);
            DeviceList withStolen = tablet.GetDeviceList().Ok();
            Assert.Contains(stolen.DeviceId, withStolen.Devices);

            // Bob has known it longer than the tablet, and the phone signs a new list.
            Assert.True(bob.SetDevices("alice", withStolen).Ok());
            bob.InitializeSession("alice", stolen.DeviceId, stolen.CreatePreKeyPublication(1).Ok().TakeBundle()).Fails(CryptoErrorCode.UnknownDevice);
            Assert.DoesNotContain(new AccountDevice("alice", stolen.DeviceId), bob.GetDevicesWithoutSession("alice").Ok());
            Assert.Contains(new AccountDevice("alice", browser.DeviceId), bob.GetDevicesWithoutSession("alice").Ok());
            Assert.True(phone.SetDevices(null, withStolen).Ok());
            DeviceList repaired = phone.GetDeviceList().Ok();
            Assert.Equal([phone.DeviceId, tablet.DeviceId, browser.DeviceId], repaired.Devices);
            Assert.True(repaired.Version > withStolen.Version);

            // The others learn it from the phone, also those who have seen neither the removal nor the repair.
            Assert.True(tablet.SetDevices(null, repaired).Ok());
            Assert.Equal(repaired.Devices, tablet.GetDeviceList().Ok().Devices);
            AccountMessaging carol = network.CreateAccount("carol");
            carol.SetDevices("alice", withStolen).Ok();
            Assert.Contains(new AccountDevice("alice", stolen.DeviceId), carol.GetDevicesWithoutSession("alice").Ok());
            Assert.True(carol.SetDevices("alice", repaired).Ok());
            Assert.DoesNotContain(new AccountDevice("alice", stolen.DeviceId), carol.GetDevicesWithoutSession("alice").Ok());
        }

        /// <summary>The phone and the tablet each add a device without knowing of the other one. Nobody is removed, so nobody may get lost, in whatever order the others see the lists.</summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void TwoManagers_DoNotLoseADevice(bool phoneFirst)
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging laptop = Link(network, phone);
            DeviceList withLaptop = phone.GetDeviceList().Ok();
            Wait(phone);
            AccountMessaging browser = Link(network, tablet);
            DeviceList withBrowser = tablet.GetDeviceList().Ok();
            Assert.NotEqual(laptop.DeviceId, browser.DeviceId);
            bob.SetDevices("alice", phoneFirst ? withLaptop : withBrowser).Ok();
            bob.SetDevices("alice", phoneFirst ? withBrowser : withLaptop).Ok();

            // The laptop is not in the newest list, but nobody has removed it. So everybody who knows both lists goes on with it, before they are combined.
            uint[] all = [.. new[] { phone, tablet, laptop, browser }.Select(device => device.DeviceId).OrderBy(item => item)];
            Assert.Equal(all, bob.GetDevicesWithoutSession("alice").Ok().Select(device => device.DeviceId).OrderBy(item => item));
            laptop.SetDevices(null, withBrowser).Ok();
            Assert.True(laptop.HasAccount);
            Assert.Equal(3, laptop.GetDevicesWithoutSession(null).Ok().Count);
            Assert.True(phone.SetDevices(null, withBrowser).Ok());
            DeviceList combined = phone.GetDeviceList().Ok();
            Assert.Equal(all, combined.Devices.OrderBy(item => item));
            foreach (AccountMessaging device in new[] { tablet, laptop, browser })
            {
                device.SetDevices(null, combined).Ok();
                Assert.True(device.HasAccount);
                Assert.Equal(combined.Id, device.GetDeviceList().Ok().Id);
            }

            Assert.False(bob.SetDevices("alice", combined).Ok());
            network.Upload("alice", phone);
            network.Upload("alice", laptop);
            network.Introduce(laptop, "bob", withSessions: false);
            laptop.InitializeSession("bob", bob.DeviceId, network.BundleOf("bob", 1)).Ok();
            byte[] message = MessageFor(laptop.Send("bob", [1]).Ok(), "bob", bob.DeviceId);
            Assert.Equal(new AccountDevice("alice", laptop.DeviceId), bob.Receive(message).Ok().Sender);
        }

        /// <summary>The clock of the tablet is slow, so its list with the removal looks older than the one that Bob has. He gets it with the next message nevertheless, and believes it.</summary>
        [Fact]
        public void Removal_CountsInAnOlderListToo()
        {
            TestClock clock = new();
            using AccountMessaging phone = Open(clock);
            using AccountMessaging tablet = Open(new TestClock { Now = clock.Now.AddHours(-2) });
            using AccountMessaging stolen = Open(clock);
            using AccountMessaging browser = Open(clock);
            using AccountMessaging bob = Open(clock);
            phone.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            Add(phone, tablet, canManageDevices: true);
            Add(phone, stolen);
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            tablet.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok();
            Talk(tablet, "bob", bob, "alice");

            clock.Advance(TimeSpan.FromHours(1));
            Add(phone, browser);
            bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok();
            tablet.RemoveDevice(stolen.DeviceId).Ok();
            Assert.True(tablet.GetDeviceList().Ok().Version < phone.GetDeviceList().Ok().Version);
            byte[] message = MessageFor(tablet.Send("bob", "My laptop was stolen"u8.ToArray()).Ok(), "bob", bob.DeviceId);
            Assert.True(bob.Receive(message).Ok().DevicesChanged);
            Assert.DoesNotContain(new AccountDevice("alice", stolen.DeviceId), bob.GetDevicesWithoutSession("alice").Ok());
            Assert.Contains(new AccountDevice("alice", browser.DeviceId), bob.GetDevicesWithoutSession("alice").Ok());

            // The answer of Bob brings the other list to the tablet, although the server has never mentioned it. The tablet then combines both.
            AccountMessage answer = tablet.Receive(MessageFor(bob.Send("alice", [1]).Ok(), "alice", tablet.DeviceId)).Ok();
            Assert.True(answer.OwnDevicesChanged);
            Assert.False(answer.DevicesChanged);
            DeviceList combined = tablet.GetDeviceList().Ok();
            Assert.Equal([phone.DeviceId, tablet.DeviceId, browser.DeviceId], combined.Devices);
            Assert.True(phone.SetDevices(null, combined).Ok());
            Assert.Equal(combined.Id, phone.GetDeviceList().Ok().Id);
        }

        /// <summary>
        /// The tablet removes a stolen laptop, and then gets lost itself. The phone has not heard of the first removal, and brings the laptop back when it removes the tablet. Bob still has the
        /// signed list of the tablet, and the phone gets it from him.
        /// </summary>
        [Fact]
        public void Removal_SurvivesTheDeviceThatHasSignedIt()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");
            network.Introduce(phone, "bob");
            Talk(phone, "bob", bob, "alice");
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            tablet.RemoveDevice(stolen.DeviceId).Ok();
            bob.SetDevices("alice", tablet.GetDeviceList().Ok()).Ok();
            Wait(tablet);
            phone.RemoveDevice(tablet.DeviceId).Ok();
            DeviceList withStolen = phone.GetDeviceList().Ok();
            Assert.Equal([phone.DeviceId, stolen.DeviceId], withStolen.Devices);

            byte[] message = MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId);
            Assert.True(bob.Receive(message).Ok().DevicesChanged);
            AccountSendResult answer = bob.Send("alice", [2]).Ok();
            Assert.Equal([phone.DeviceId], answer.Messages.Where(sent => sent.Recipient.Contact != null).Select(sent => sent.Recipient.DeviceId));
            Assert.True(phone.Receive(MessageFor(answer, "alice", phone.DeviceId)).Ok().OwnDevicesChanged);
            DeviceList repaired = phone.GetDeviceList().Ok();
            Assert.Equal([phone.DeviceId], repaired.Devices);
            AccountMessaging carol = network.CreateAccount("carol");
            carol.SetDevices("alice", withStolen).Ok();
            carol.SetDevices("alice", repaired).Ok();
            Assert.Equal([new AccountDevice("alice", phone.DeviceId)], carol.GetDevicesWithoutSession("alice").Ok());

            // Bob sends the list only once, and everything is small again at the end.
            message = MessageFor(phone.Send("bob", [3]).Ok(), "bob", bob.DeviceId);
            bob.Receive(message).Ok();
            byte[] last = MessageFor(bob.Send("alice", [4]).Ok(), "alice", phone.DeviceId);
            Assert.False(phone.Receive(last).Ok().OwnDevicesChanged);
            Assert.Equal(472, last.Length);
            Assert.Equal(472, MessageFor(phone.Send("bob", [5]).Ok(), "bob", bob.DeviceId).Length);
        }

        /// <summary>A new device and a restored backup know as well which devices are gone.</summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void RemovedDevices_AreKnownToNewDevices(bool fromBackup)
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            DeviceList withStolen = network.DevicesOf("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging laptopOfBob = network.LinkDevice("bob", bob);
            phone.SetDevices("bob", network.DevicesOf("bob")).Ok();
            bob.RemoveDevice(laptopOfBob.DeviceId).Ok();
            phone.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            phone.RemoveDevice(stolen.DeviceId).Ok();
            byte[] stolenIdentity = stolen.Messaging.LocalIdentity!.Digest;

            AccountMessaging device = network.CreateDevice();
            if (fromBackup)
            {
                using RecoveryKey key = RecoveryKey.Generate();
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, withStolen, [stolen.DeviceId]).Fails(CryptoErrorCode.UnknownDevice);

                // Now the list of the server is the latest one, but the backup knows better which device was removed.
                DeviceList latest = AccountNetwork.SignWith(phone, stolenIdentity);
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, latest, [stolen.DeviceId]).Fails(CryptoErrorCode.UnknownDevice);
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, withStolen).Ok();
            }
            else
            {
                device.CompleteLink(phone.AddDevice(device.CreateLinkRequest().Ok(), canManageDevices: true).Ok()).Ok();
            }

            // Another device with the account key, which has an old list, adds the removed devices.
            IReadOnlyList<AccountDevice> others = device.GetDevicesWithoutSession(null).Ok();
            device.SetDevices(null, AccountNetwork.SignWith(device, stolenIdentity)).Ok();
            Assert.Equal(others, device.GetDevicesWithoutSession(null).Ok());
            Assert.DoesNotContain(stolen.DeviceId, device.GetDeviceList().Ok().Devices);
            Assert.False(device.SetDevices("bob", AccountNetwork.SignWith(bob, laptopOfBob.Messaging.LocalIdentity!.Digest)).Ok());
            Assert.Equal([new AccountDevice("bob", bob.DeviceId)], device.GetDevicesWithoutSession("bob").Ok());
        }

        /// <summary>The restored phone does not know the browser, which was added after the backup. The server could hide that, but the account starts again, so nobody brings the browser back.</summary>
        [Fact]
        public void RestoredAccount_StartsAgain()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            AccountMessaging browser = Link(network, phone);
            DeviceList withBrowser = phone.GetDeviceList().Ok();
            AccountMessaging bob = network.CreateAccount("bob");
            bob.SetDevices("alice", withBrowser).Ok();
            Wait(phone);
            AccountMessaging restored = network.CreateDevice();
            restored.RestoreBackup(backup, key, null).Ok();
            DeviceList first = restored.GetDeviceList().Ok();
            Assert.Single(first.Removed);
            Assert.True(bob.SetDevices("alice", first).Ok());
            Assert.Equal([new AccountDevice("alice", restored.DeviceId)], bob.GetDevicesWithoutSession("alice").Ok());

            // Nobody takes the earlier list into account any more.
            Assert.False(restored.SetDevices(null, withBrowser).Ok());
            Assert.Equal(first.Id, restored.GetDeviceList().Ok().Id);
            Assert.False(bob.SetDevices("alice", withBrowser).Ok());
            AccountMessaging carol = network.CreateAccount("carol");
            carol.SetDevices("alice", withBrowser).Ok();
            Assert.True(carol.SetDevices("alice", first).Ok());
            Assert.Equal([new AccountDevice("alice", restored.DeviceId)], carol.GetDevicesWithoutSession("alice").Ok());
            browser.SetDevices(null, restored.GetDeviceList().Ok()).Ok();
            Assert.True(browser.IsRemoved);
        }

        [Fact]
        public void RemovedDevice_IsNotAddedAgainWithItsOldIdentity()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.CreateDevice();
            byte[] request = laptop.CreateLinkRequest().Ok();
            phone.AddDevice(request).Ok();
            uint number = phone.GetDeviceList().Ok().Devices[1];
            phone.RemoveDevice(number).Ok();
            phone.AddDevice(request).Fails(CryptoErrorCode.InvalidArgument);
            Assert.False(phone.RemoveDevice(number).Ok());
            using RecoveryKey key = RecoveryKey.Generate();
            laptop.RestoreBackup(phone.CreateBackup(key).Ok(), key, null).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void TooManyDevices_AreRefused()
        {
            using AccountNetwork network = new(CipherSuite.ClassicalP384);
            AccountMessaging phone = network.CreateAccount("alice");
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            using AsymmetricKeyPair accountKey = phone.GetAccountKey();
            DeviceEntry[] many = [.. Enumerable.Range(1, 100).Select(i => new DeviceEntry([(byte)i, .. new byte[63]]))];
            (long version, long start) = (DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeMilliseconds(), phone.GetDeviceList().Ok().Start);
            SuiteContext suite = phone.Messaging.Suite;
            DeviceList full = DeviceList.Sign(suite, accountKey, version, start, many, []);
            Assert.Throws<ProtocolException>(() => DeviceList.Sign(suite, accountKey, version, start, [.. many, new DeviceEntry(new byte[64])], []));
            Assert.Throws<ProtocolException>(() => DeviceList.Sign(suite, accountKey, version, start, [many[0], many[0]], []));
            Assert.Throws<ProtocolException>(() => DeviceList.Sign(suite, accountKey, version, start, many, [DeviceEntry.GetRemovedId(many[3].IdentityDigest)]));
            AccountMessaging device = network.CreateDevice();
            device.RestoreBackup(backup, key, full, full.Devices).Fails(CryptoErrorCode.InvalidArgument);
            device.RestoreBackup(backup, key, full, full.Devices.Take(99)).Ok();
            Assert.Equal(100, DeviceList.FromBytes(device.GetDeviceList().Ok().ToBytes()).Ok().Devices.Count);
        }

        /// <summary>A new device of Bob sends its group key first. Alice has to change the group before she can take it, and for that she has to know the device.</summary>
        [Fact]
        public void RefusedMessage_StillBringsTheNewDevices()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice", storage);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(alice, "bob", withSessions: false);
            using GroupSession group = network.CreateGroup(alice);
            alice.UpdateGroup(group, ["bob"]).Ok();
            AccountMessaging laptop = network.LinkDevice("bob", bob);
            network.Introduce(laptop, "alice", withSessions: false);
            laptop.InitializeSession("alice", alice.DeviceId, network.BundleOf("alice", 1)).Ok();
            using GroupSession groupOfLaptop = network.CreateGroup(laptop);
            laptop.UpdateGroup(groupOfLaptop, ["alice"]).Ok();
            byte[] key = MessageFor(laptop.SendGroupKey(groupOfLaptop).Ok(), "alice", alice.DeviceId);
            alice.Receive(key, _ => group).Fails(CryptoErrorCode.NotAMember);
            Assert.True(alice.UpdateGroup(group, ["bob"]).Ok());
            Assert.True(alice.Receive(key, _ => group).Ok().DevicesChanged);
            group.Decrypt(groupOfLaptop.Encrypt([1]).Ok()).Ok();
            using AccountMessaging restarted = network.CreateDevice(storage.Copy());
            Assert.Contains(laptop.LocalAddress, restarted.Messaging.ListPeers());
        }

        /// <summary>A stolen laptop was removed. It still has an old list, and gets the newest certificate of the account from a message to the thief.</summary>
        [Fact]
        public void RemovedDevice_CannotIntroduceItselfToNewContacts()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging carol = network.CreateAccount("carol");
            network.Introduce(stolen, "carol", withSessions: false);
            phone.RemoveDevice(stolen.DeviceId).Ok();
            network.Upload("alice", phone);
            stolen.SenderCertificate = phone.SenderCertificate;
            stolen.InitializeSession("carol", carol.DeviceId, network.BundleOf("carol", 1)).Ok();
            byte[] message = MessageFor(stolen.Send("carol", "It is me, Alice"u8.ToArray()).Ok(), "carol", carol.DeviceId);

            // The certificate says that the list is outdated. So Carol needs the one of the server, and finds out that the laptop is gone.
            carol.Receive(message).Fails(CryptoErrorCode.UnknownSender);
            Assert.Empty(carol.ListContacts());
            Assert.Equal(new AccountSender(null, "alice", null), carol.IdentifySender(message).Ok());
            carol.SetDevices("alice", network.DevicesOf("alice")).Ok();
            carol.Receive(message).Fails(CryptoErrorCode.UnknownDevice);
            carol.IdentifySender(message).Fails(CryptoErrorCode.UnknownDevice);
        }

        /// <summary>The account was restored by a phone whose clock is behind. The list of the stolen laptop has a higher version, but it is from before.</summary>
        [Fact]
        public void RemovedDevice_CannotUseAListFromBeforeTheRestore()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            DeviceList later = AccountNetwork.SignWith(phone, [1, .. new byte[63]]);
            stolen.SetDevices(null, later).Ok();
            AccountMessaging restored = network.CreateDevice();
            restored.RestoreBackup(backup, key, null).Ok();
            Assert.True(restored.GetDeviceList().Ok().Version < later.Version);
            network.Upload("alice", restored);
            AccountMessaging carol = network.CreateAccount("carol");
            network.Introduce(stolen, "carol", withSessions: false);
            stolen.SenderCertificate = restored.SenderCertificate;
            stolen.InitializeSession("carol", carol.DeviceId, network.BundleOf("carol", 1)).Ok();
            byte[] message = MessageFor(stolen.Send("carol", [1]).Ok(), "carol", carol.DeviceId);
            carol.Receive(message).Fails(CryptoErrorCode.UnknownSender);
            Assert.Null(carol.IdentifySender(message).Ok().Devices);
        }

        /// <summary>The same can happen to an honest device that has not asked the server for some time.</summary>
        [Fact]
        public void OutdatedDevice_CanIntroduceItselfWithTheHelpOfTheServer()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            AccountMessaging carol = network.CreateAccount("carol");
            Wait(phone);
            Link(network, phone);
            network.Upload("alice", phone);
            tablet.SenderCertificate = phone.SenderCertificate;
            network.Introduce(tablet, "carol", withSessions: false);
            tablet.InitializeSession("carol", carol.DeviceId, network.BundleOf("carol", 1)).Ok();
            byte[] message = MessageFor(tablet.Send("carol", [1]).Ok(), "carol", carol.DeviceId);
            carol.Receive(message).Fails(CryptoErrorCode.UnknownSender);
            string name = carol.IdentifySender(message).Ok().CertifiedName!;
            carol.SetDevices(name, network.DevicesOf(name)).Ok();
            Assert.Equal(new AccountDevice("alice", tablet.DeviceId), carol.IdentifySender(message).Ok().Sender);
            Assert.Equal([1], carol.Receive(message).Ok().Data);
        }

        /// <summary>The user accepts a new account, for example because the old one was stolen with the phone. The old one must not stay in the groups.</summary>
        [Fact]
        public void AcceptedAccount_IsReportedAsAChange()
        {
            using AccountNetwork network = new();
            using AccountNetwork later = new();
            AccountMessaging alice = network.CreateAccount("alice");
            network.CreateAccount("bob");
            network.Introduce(alice, "bob");
            using GroupSession group = network.CreateGroup(alice);
            alice.UpdateGroup(group, ["bob"]).Ok();
            AccountMessaging newBob = later.CreateAccount("bob");
            alice.SetDevices("bob", later.DevicesOf("bob")).Fails(CryptoErrorCode.IdentityChanged);
            Assert.Single(alice.Messaging.ListPeers());
            alice.AcceptNewAccount("bob", alice.GetPendingSafetyNumber("bob").Ok()).Ok();
            Assert.Empty(alice.Messaging.ListPeers());
            alice.SendGroupKey(group).Fails(CryptoErrorCode.UnknownDevice);
            Assert.True(alice.SetDevices("bob", later.DevicesOf("bob")).Ok());
            Assert.False(alice.SetDevices("bob", later.DevicesOf("bob")).Ok());
            Assert.True(alice.UpdateGroup(group, ["bob"]).Ok());
            Assert.Equal([newBob.LocalAddress], group.GetParticipants());
            Assert.True(group.IsRekeyRequired);
        }

        /// <summary>
        /// The disk is full while the phone combines two lists. What it signs next must neither bring the removed device back nor lose the one that it has added before the other list came.
        /// </summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void FullDisk_DoesNotLeadToAWrongSignature(bool removes)
        {
            for (int writes = 0; writes < 8; writes++)
            {
                using AccountNetwork network = new();
                TestStorage storage = new();
                AccountMessaging phone = network.CreateAccount("alice", storage);
                AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
                AccountMessaging stolen = network.LinkDevice("alice", phone);
                tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
                Talk(tablet, null, phone, null);
                phone.RemoveDevice(stolen.DeviceId).Ok();
                AccountMessaging laptop = Link(network, phone);
                Wait(phone);
                AccountMessaging browser = Link(network, tablet);
                byte[] message = MessageFor(tablet.Send(null, [1]).Ok(), null, phone.DeviceId);
                storage.StaysFull = true;
                storage.WritesUntilFailure = writes;
                CryptoResult<AccountMessage> received = phone.Receive(message);
                storage.WritesUntilFailure = int.MaxValue;
                AccountMessage result = received.IsSuccess ? received.Value : phone.Receive(message).Ok();
                Assert.True(result.OwnDevicesChanged);

                // When the list is not complete yet, the next operation completes it.
                AccountMessaging last = browser;
                if (removes)
                {
                    Assert.True(phone.RemoveDevice(browser.DeviceId).Ok());
                }
                else
                {
                    last = Link(network, phone);
                }

                Assert.Equal(
                    new[] { phone, tablet, laptop, browser, last }.Where(device => !removes || device != browser).Select(device => device.DeviceId).Distinct().OrderBy(item => item),
                    phone.GetDeviceList().Ok().Devices.OrderBy(item => item));
            }
        }

        /// <summary>A server never tells the tablet that the phone has removed a device. Bob knows it from the phone, and his answer tells the tablet.</summary>
        [Fact]
        public void Contact_TellsADeviceWhatItsAccountHasChanged()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");
            tablet.SetDevices(null, network.DevicesOf("alice")).Ok();
            network.Introduce(tablet, "bob", withSessions: false);
            Talk(bob, "alice", tablet, "bob");
            int normal = MessageFor(bob.Send("alice", [1]).Ok(), "alice", tablet.DeviceId).Length;
            phone.RemoveDevice(stolen.DeviceId).Ok();
            Assert.True(bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok());

            // Bob says which list he knows. The tablet then sends its own one, and gets the new one with the next answer, once.
            List<int> sizes = [];
            List<bool> changes = [];
            for (byte i = 0; i < 4; i++)
            {
                bob.Receive(MessageFor(tablet.Send("bob", [i]).Ok(), "bob", bob.DeviceId)).Ok();
                byte[] answer = MessageFor(bob.Send("alice", [i]).Ok(), "alice", tablet.DeviceId);
                byte[] another = MessageFor(bob.Send("alice", [i]).Ok(), "alice", tablet.DeviceId);
                Assert.Equal(normal, another.Length);
                sizes.Add(answer.Length);
                AccountMessage received = tablet.Receive(answer).Ok();
                Assert.False(received.DevicesChanged);
                changes.Add(received.OwnDevicesChanged);
                Assert.False(tablet.Receive(another).Ok().OwnDevicesChanged);
            }

            Assert.Equal([false, true, false, false], changes);
            Assert.Equal([true, false, true, true], sizes.Select(size => size == normal));
            Assert.Equal([phone.DeviceId, tablet.DeviceId], tablet.GetDeviceList().Ok().Devices);
            Assert.False(tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok());
        }

        /// <summary>Bob knows two lists, and the watch has an older one than both. Bob tells it until it shows that it knows both as well, whatever gets lost.</summary>
        [Fact]
        public void Contact_TellsADeviceBothLists()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging watch = network.LinkDevice("alice", phone);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            tablet.SetDevices(null, network.DevicesOf("alice")).Ok();
            watch.SetDevices(null, network.DevicesOf("alice")).Ok();
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");
            network.Introduce(watch, "bob", withSessions: false);
            Talk(bob, "alice", watch, "bob");
            int normal = Send().Length;
            tablet.RemoveDevice(stolen.DeviceId).Ok();
            Wait(tablet);
            AccountMessaging browser = Link(network, phone);
            bob.SetDevices("alice", tablet.GetDeviceList().Ok()).Ok();
            bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok();

            List<(bool BobTells, bool WatchTells)> sizes = [];
            for (int i = 0; i < 5; i++)
            {
                // The first answer with the lists gets lost.
                byte[] answer = Send();
                bool hasNews = i != 1 && watch.Receive(answer).Ok().OwnDevicesChanged;
                Assert.Equal(i == 2, hasNews);
                byte[] message = MessageFor(watch.Send("bob", [1]).Ok(), "bob", bob.DeviceId);
                bob.Receive(message).Ok();
                sizes.Add((answer.Length > normal, message.Length > normal));
            }

            Assert.Equal([(false, true), (true, true), (true, false), (false, false), (false, false)], sizes);
            Assert.Equal(
                new[] { phone, tablet, browser }.Select(device => device.DeviceId).OrderBy(item => item),
                watch.GetDevicesWithoutSession(null).Ok().Select(device => device.DeviceId).OrderBy(item => item));

            byte[] Send() => MessageFor(bob.Send("alice", [1]).Ok(), "alice", watch.DeviceId);
        }

        /// <summary>A contact can only pass on lists that the account has signed.</summary>
        [Fact]
        public async Task Contact_CannotChangeTheOwnDevices()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging mallory = network.CreateAccount("mallory");
            network.Introduce(alice, "mallory");
            network.Introduce(mallory, "alice");
            Talk(alice, "mallory", mallory, "alice");
            DeviceList list = alice.GetDeviceList().Ok();
            byte[] forged = list.ToBytes();
            forged[4 + 4 + list.AccountKey.Length + 1] = 1;
            byte[] binding = AccountContent.Bind(
                mallory.Messaging.Suite, mallory.GetDeviceList().Ok().GetAccountFingerprint(), list.GetAccountFingerprint());
            await Send(DeviceList.FromBytes(forged).Ok(), CryptoErrorCode.AuthenticationFailed);
            await Send(mallory.GetDeviceList().Ok(), CryptoErrorCode.IdentityChanged);
            Assert.Equal(list.Id, alice.GetDeviceList().Ok().Id);

            async Task Send(DeviceList recipientList, CryptoErrorCode error)
            {
                AccountContent content = new(binding, new byte[16], [], [recipientList], AccountContentKind.Data, null, [1]);
                alice.Receive((await mallory.Messaging.SendAccountContent(alice.LocalAddress, content.ToBytes())).Ok()).Fails(error);
            }
        }

        /// <summary>
        /// The phone was restored from a backup, and does not know the browser. The tablet adds the watch and removes the laptop without knowing of that. The removal counts, but the watch needs a new link,
        /// because nobody can tell it from the browser. Everybody agrees on that, in whatever order the lists arrive.
        /// </summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void NewStart_SurvivesLaterChanges(bool isTabletFirst)
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging laptop = Link(network, phone);
            DeviceList withTablet = phone.GetDeviceList().Ok();
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            AccountMessaging browser = Link(network, phone);
            DeviceList withBrowser = phone.GetDeviceList().Ok();
            tablet.SetDevices(null, withBrowser).Ok();
            Wait(phone);
            AccountMessaging restored = network.CreateDevice();
            restored.RestoreBackup(backup, key, withTablet, [tablet.DeviceId, laptop.DeviceId]).Ok();
            Wait(restored);
            DeviceList restart = restored.GetDeviceList().Ok();
            AccountMessaging watch = Link(network, tablet);
            tablet.RemoveDevice(laptop.DeviceId).Ok();
            DeviceList unaware = tablet.GetDeviceList().Ok();
            if (isTabletFirst)
            {
                Assert.True(tablet.SetDevices(null, restart).Ok());
                restored.SetDevices(null, tablet.GetDeviceList().Ok()).Ok();
            }
            else
            {
                Assert.True(restored.SetDevices(null, unaware).Ok());
                tablet.SetDevices(null, restored.GetDeviceList().Ok()).Ok();
            }

            uint[] expected = [.. new[] { restored, tablet }.Select(device => device.DeviceId).OrderBy(id => id)];
            Assert.Equal(expected, restored.GetDeviceList().Ok().Devices.OrderBy(id => id));
            Assert.Equal(restored.GetDeviceList().Ok().Id, tablet.GetDeviceList().Ok().Id);
            DeviceList[] lists = [withBrowser, restart, unaware, restored.GetDeviceList().Ok()];
            for (int i = 0; i < 2; i++)
            {
                AccountMessaging contact = network.CreateAccount($"contact {i}");
                foreach (DeviceList list in i == 0 ? lists : Enumerable.Reverse(lists))
                {
                    contact.SetDevices("alice", list).Ok();
                }

                Assert.Equal(expected, contact.GetDevicesWithoutSession("alice").Ok().Select(device => device.DeviceId).OrderBy(id => id));
            }

            Assert.All(new[] { browser, watch, laptop }, device =>
            {
                device.SetDevices(null, restored.GetDeviceList().Ok()).Ok();
                Assert.True(device.IsRemoved);
            });
        }

        /// <summary>Two lists before the backup is restored: the one of the server lacks the laptop, and the backup lacks the browser. The user has both devices, and keeps them.</summary>
        [Fact]
        public void Restore_KnowsTheDevicesOfBothLists()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging stolen = Link(network, phone);
            phone.RemoveDevice(stolen.DeviceId).Ok();
            AccountMessaging laptop = Link(network, phone);
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            Wait(phone);
            AccountMessaging browser = Link(network, tablet);
            AccountMessaging restored = network.CreateDevice();
            restored.RestoreBackup(backup, key, tablet.GetDeviceList().Ok(), [laptop.DeviceId, browser.DeviceId]).Ok();
            DeviceList list = restored.GetDeviceList().Ok();
            Assert.Equal(new[] { laptop, browser, restored }.Select(device => device.DeviceId).OrderBy(id => id), list.Devices.OrderBy(id => id));

            // The list itself names all others, so nobody needs to know the earlier ones.
            Assert.Equal(
                new[] { phone, tablet, stolen }.Select(device => Convert.ToHexString(DeviceEntry.GetRemovedId(device.Messaging.LocalIdentity!.Digest))).OrderBy(id => id),
                list.Removed.Select(Convert.ToHexString).OrderBy(id => id));
        }

        /// <summary>A message with a new own device is refused, and before it comes again, the phone adds another device. The application must hear of the first one nevertheless.</summary>
        [Fact]
        public void RefusedMessage_DoesNotHideOwnDevices()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            using GroupSession group = network.CreateGroup(phone);
            phone.UpdateGroup(group, []).Ok();
            AccountMessaging browser = Link(network, tablet);
            browser.InitializeSession(null, phone.DeviceId, network.BundleOf("alice", 1)).Ok();
            using GroupSession groupOfBrowser = network.CreateGroup(browser);
            browser.UpdateGroup(groupOfBrowser, []).Ok();
            byte[] key = MessageFor(browser.SendGroupKey(groupOfBrowser).Ok(), null, phone.DeviceId);
            phone.Receive(key, _ => group).Fails(CryptoErrorCode.NotAMember);
            Link(network, phone);
            phone.UpdateGroup(group, []).Ok();
            Assert.True(phone.Receive(key, _ => group).Ok().OwnDevicesChanged);
        }

        /// <summary>A stolen laptop tells the phone that the account of Mallory is the one of Carol. When it is removed, the name has to go as well, or Mallory could write as Carol. But no message gets lost, because the account could be a real friend, too.</summary>
        [Fact]
        public async Task ReportedName_GoesWithTheDeviceThatReportedIt()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging phone = network.CreateAccount("alice", storage);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging mallory = network.CreateAccount("mallory");
            mallory.SenderCertificate = null;
            network.CreateAccount("carol");
            network.CreateAccount("bob");
            network.Connect(stolen, null);
            await Report("carol", mallory.GetDeviceList().Ok());
            await Report("bob", network.DevicesOf("bob"));
            Assert.Equal(2, phone.ListContacts().Count);

            // The server confirms one of them, so the phone knows this contact from somebody else as well.
            Assert.True(phone.SetDevices("bob", network.DevicesOf("bob")).Ok());
            AccountMessaging earlier = Link(network, mallory);
            DeviceList withEarlier = mallory.GetDeviceList().Ok();
            mallory.RemoveDevice(earlier.DeviceId).Ok();
            mallory.SetDevices("alice", phone.GetDeviceList().Ok()).Ok();
            Talk(mallory, "alice", phone, "carol");
            byte[] message = MessageFor(mallory.Send("alice", [2]).Ok(), "alice", phone.DeviceId);
            List<TestStorage> crashes = [];
            storage.AfterWrite = () => crashes.Add(storage.Copy());
            phone.RemoveDevice(stolen.DeviceId).Ok();
            storage.AfterWrite = () => { };
            Assert.Equal(["bob"], phone.ListContacts());
            Assert.Null(phone.Resolve(mallory.LocalAddress));
            Assert.True(phone.SetDevices("carol", network.DevicesOf("carol")).Ok());
            foreach (TestStorage crash in crashes.Skip(1))
            {
                // The phone finishes what it has started, and the session goes on when the account gets another name.
                using AccountMessaging restarted = network.CreateDevice(crash);
                Assert.Equal(["bob"], restarted.ListContacts());
                restarted.Receive(message).Fails(CryptoErrorCode.UnknownSender);
                AccountSender sender = restarted.IdentifySender(message).Ok();
                Assert.Null(sender.Sender);
                Assert.Equal(mallory.GetDeviceList().Ok().GetAccountFingerprint(), sender.Devices!.GetAccountFingerprint());
                restarted.SetDevices("somebody", sender.Devices).Ok();
                Assert.Equal([2], restarted.Receive(message).Ok().Data);
                Assert.Empty(restarted.GetDevicesWithoutSession("somebody").Ok());
            }

            // A new session works in the same way, also when the message does not contain the device list any more. What is known about the devices is not forgotten with the name.
            mallory.InitializeSession("alice", phone.DeviceId, network.BundleOf("alice", 1)).Ok();
            message = MessageFor(mallory.Send("alice", [3]).Ok(), "alice", phone.DeviceId);
            phone.Receive(message).Fails(CryptoErrorCode.UnknownSender);
            Assert.InRange(message.Length, 1000, 6000);
            Assert.Equal(mallory.GetDeviceList().Ok().Id, phone.IdentifySender(message).Ok().Devices!.Id);
            int records = storage.Records.Count;
            phone.SetDevices("somebody", withEarlier).Ok();
            Assert.Equal(records, storage.Records.Count);
            Assert.DoesNotContain(new AccountDevice("somebody", earlier.DeviceId), phone.GetDevicesWithoutSession("somebody").Ok());
            Assert.Equal("somebody", phone.Receive(message).Ok().Sender.Contact);
            using AccountMessaging last = network.CreateDevice(storage.Copy());
            Assert.Equal(["bob", "carol", "somebody"], last.ListContacts().OrderBy(item => item));

            async Task Report(string name, DeviceList account)
            {
                byte[] own = phone.GetDeviceList().Ok().GetAccountFingerprint();
                CopiedRecipient recipient = new(name, account.GetAccountFingerprint(), false);
                AccountContent copy = new(AccountContent.Bind(phone.Messaging.Suite, own, own), new byte[16], [stolen.GetDeviceList().Ok()], [], AccountContentKind.Copy, recipient, [1]);
                phone.Receive((await stolen.Messaging.SendAccountContent(phone.LocalAddress, copy.ToBytes())).Ok()).Ok();
            }
        }

        /// <summary>A device that only reads never answers. After a month the session cannot be used any more, and the application has to notice it in time.</summary>
        [Fact]
        public void DeviceThatOnlyReads_StaysReachable()
        {
            TestClock clock = new();
            using AccountMessaging phone = Open(clock);
            using AccountMessaging laptop = Open(clock);
            using AccountMessaging bob = Open(clock);
            phone.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            Add(phone, laptop);
            phone.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok();
            int sessions = 0;
            for (int day = 0; day < 100; day++)
            {
                sessions += Connect(phone, "bob", bob) + Connect(phone, null, laptop);
                AccountSendResult sent = phone.Send("bob", [(byte)day]).Ok();
                Assert.Empty(sent.DevicesWithoutSession);
                Assert.Equal([(byte)day], bob.Receive(MessageFor(sent, "bob", bob.DeviceId)).Ok().Data);
                Assert.Equal([(byte)day], laptop.Receive(MessageFor(sent, null, laptop.DeviceId)).Ok().Data);
                clock.Advance(TimeSpan.FromDays(1));
            }

            Assert.Equal(8, sessions);
            clock.Advance(TimeSpan.FromDays(31));
            Assert.Equal([new AccountDevice("bob", bob.DeviceId)], phone.GetDevicesWithoutSession("bob").Ok());
            Assert.False(phone.Messaging.HasSession(bob.LocalAddress));
            phone.Send("bob", [1]).Fails(CryptoErrorCode.NoSession);
        }

        /// <summary>The sessions are deleted first, and then the contact. So the application can repeat it after an error.</summary>
        [Fact]
        public void Crash_LeavesNoSessionsOfADeletedContact()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice", storage);
            network.LinkDevice("bob", network.CreateAccount("bob"));
            network.Introduce(alice, "bob");
            Assert.Equal(2, alice.Messaging.ListPeers().Count);
            List<TestStorage> crashes = [];
            storage.AfterWrite = () => crashes.Add(storage.Copy());
            alice.RemoveContact("bob").Ok();
            storage.AfterWrite = () => { };
            Assert.True(crashes.Count >= 6);
            foreach (TestStorage crash in crashes)
            {
                using AccountMessaging restarted = network.CreateDevice(crash);
                Assert.True(restarted.ListContacts().Count == 1 || restarted.Messaging.ListPeers().Count == 0);
            }

            network.Introduce(alice, "bob");
            storage.StaysFull = true;
            storage.WritesUntilFailure = 3;
            alice.RemoveContact("bob").Fails(CryptoErrorCode.StorageFailed);
            storage.WritesUntilFailure = int.MaxValue;
            Assert.True(alice.RemoveContact("bob").Ok());
            Assert.Empty(alice.Messaging.ListPeers());
        }

        /// <summary>The list arrives with a message, and the computer fails at any point while it is processed.</summary>
        [Fact]
        public void Crash_DoesNotHideTheChange()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice", storage);
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging stolen = network.LinkDevice("bob", bob);
            network.Introduce(alice, "bob");
            network.Send(alice, "bob", "hello");
            network.ReceiveOne(bob);
            network.ReceiveOne(stolen);
            bob.RemoveDevice(network.Id("bob", 2)).Ok();
            byte[] message = MessageFor(bob.Send("alice", "My laptop was stolen"u8.ToArray()).Ok(), "alice", network.Id("alice", 1));
            byte[] next = MessageFor(bob.Send("alice", "Did you read that?"u8.ToArray()).Ok(), "alice", network.Id("alice", 1));

            List<TestStorage> crashes = [];
            storage.AfterWrite = () => crashes.Add(storage.Copy());
            Assert.True(alice.Receive(message).Ok().DevicesChanged);
            storage.AfterWrite = () => { };
            Assert.True(crashes.Count >= 3);
            int reported = 0;
            foreach (TestStorage crash in crashes)
            {
                using AccountMessaging restarted = network.CreateDevice(crash);
                CryptoResult<AccountMessage> again = restarted.Receive(message);

                // When the message is gone, the application could have seen it. Otherwise it comes again. Only after the last step the change counts as reported.
                bool isReported = (again.IsSuccess && again.Value.DevicesChanged) || restarted.Receive(next).Ok().DevicesChanged;
                reported += isReported ? 1 : 0;
                Assert.True(isReported || ReferenceEquals(crash, crashes[^1]));
                Assert.DoesNotContain(restarted.Send("bob", [1]).Ok().Messages, sent => sent.Recipient == network.Device("bob", 2));
                Assert.Single(restarted.Messaging.ListPeers());
            }

            Assert.Equal(crashes.Count - 1, reported);
            Assert.False(alice.Receive(next).Ok().DevicesChanged);
        }

        /// <summary>The same with a disk that is full for a moment. The application goes on with the same instance.</summary>
        [Fact]
        public void FullDisk_DoesNotHideTheChange()
        {
            for (int writes = 0; writes < 12; writes++)
            {
                using AccountNetwork network = new();
                TestStorage storage = new();
                AccountMessaging alice = network.CreateAccount("alice", storage);
                AccountMessaging bob = network.CreateAccount("bob");
                AccountMessaging stolen = network.LinkDevice("bob", bob);
                network.Introduce(alice, "bob");
                network.Send(alice, "bob", "hello");
                network.ReceiveOne(bob);
                network.ReceiveOne(stolen);
                using GroupSession group = network.CreateGroup(alice);
                alice.UpdateGroup(group, ["bob"]).Ok();
                bob.RemoveDevice(network.Id("bob", 2)).Ok();
                byte[] message = MessageFor(bob.Send("alice", [1]).Ok(), "alice", network.Id("alice", 1));
                byte[] next = MessageFor(bob.Send("alice", [2]).Ok(), "alice", network.Id("alice", 1));

                storage.StaysFull = true;
                storage.WritesUntilFailure = writes;
                CryptoResult<AccountMessage> first = alice.Receive(message);
                storage.WritesUntilFailure = int.MaxValue;

                // Whatever happened, the message is not lost, and the change is reported.
                AccountMessage received = first.IsSuccess ? first.Value : alice.Receive(message).Ok();
                Assert.Equal([1], received.Data);
                Assert.True(received.DevicesChanged);

                // Even an application that ignores it cannot give the key of the group to the stolen device.
                alice.SendGroupKey(group).Fails(CryptoErrorCode.UnknownDevice);
                alice.Receive(next).Ok();
                Assert.Single(alice.Messaging.ListPeers());
                Assert.True(alice.UpdateGroup(group, ["bob"]).Ok());
                group.ReKey().Ok();
                Assert.Single(alice.SendGroupKey(group).Ok().Messages);
            }
        }

        /// <summary>A failure after the list was stored must not make a second call report that nothing is new.</summary>
        [Fact]
        public void FullDisk_DoesNotHideTheChangeOfAList()
        {
            for (int writes = 0; writes < 6; writes++)
            {
                using AccountNetwork network = new();
                TestStorage storage = new();
                AccountMessaging phone = network.CreateAccount("alice", storage);
                network.LinkDevice("alice", phone);
                network.Connect(phone, null);
                AccountMessaging bob = network.CreateAccount("bob");
                network.LinkDevice("bob", bob);
                network.Introduce(phone, "bob");
                bob.RemoveDevice(network.Id("bob", 2)).Ok();
                Retry(() => phone.SetDevices("bob", bob.GetDeviceList().Ok()));
                Retry(() => phone.RemoveDevice(network.Id("alice", 2)));
                Assert.False(phone.SetDevices("bob", bob.GetDeviceList().Ok()).Ok());
                Assert.False(phone.RemoveDevice(network.Id("alice", 2)).Ok());
                Assert.Single(phone.Messaging.ListPeers());

                void Retry(Func<CryptoResult<bool>> action)
                {
                    storage.StaysFull = true;
                    storage.WritesUntilFailure = writes;
                    CryptoResult<bool> result = action();
                    storage.WritesUntilFailure = int.MaxValue;
                    Assert.True(result.IsSuccess ? result.Value : action().Ok());
                }
            }
        }

        /// <summary>A stolen laptop tells the phone that the account of Mallory is the one of Carol, and that it was verified.</summary>
        [Fact]
        public async Task Verification_DoesNotOutliveTheDeviceThatReportedIt()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging phone = network.CreateAccount("alice", storage);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging mallory = network.CreateAccount("mallory");
            AccountMessaging bob = network.CreateAccount("bob");
            network.Connect(stolen, null);
            byte[] own = phone.GetDeviceList().Ok().GetAccountFingerprint();
            await Report("carol", mallory);
            await Report("bob", bob);
            Assert.True(phone.IsVerified("carol"));
            Assert.True(phone.IsVerified("bob"));

            // A device that is added now still knows who has reported it, and so does a backup.
            AccountMessaging early = Link(network, phone);
            using RecoveryKey recoveryKey = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(recoveryKey).Ok();
            AccountMessaging withLaptop = network.CreateDevice();
            withLaptop.RestoreBackup(backup, recoveryKey, null, [stolen.DeviceId]).Ok();
            AccountMessaging withoutLaptop = network.CreateDevice();
            withoutLaptop.RestoreBackup(backup, recoveryKey, null).Ok();
            Assert.True(early.IsVerified("carol"));
            Assert.True(withLaptop.IsVerified("carol"));
            Assert.False(withoutLaptop.IsVerified("carol"));

            // Nobody else has reported the contacts either.
            Assert.Equal(2, withLaptop.ListContacts().Count);
            Assert.Empty(withoutLaptop.ListContacts());

            // What the user does on this device counts more.
            phone.VerifySafetyNumber("bob", phone.GetSafetyNumber("bob").Ok()).Ok();
            phone.RemoveDevice(network.Id("alice", 2)).Ok();
            Assert.False(phone.IsVerified("carol"));
            Assert.True(phone.IsVerified("bob"));
            early.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            Assert.False(early.IsVerified("carol"));
            using AccountMessaging restarted = network.CreateDevice(storage.Copy());
            Assert.False(restarted.IsVerified("carol"));
            Assert.True(restarted.IsVerified("bob"));
            AccountMessaging tablet = Link(network, restarted);
            Assert.False(tablet.IsVerified("carol"));
            Assert.True(tablet.IsVerified("bob"));

            async Task Report(string name, AccountMessaging contact)
            {
                CopiedRecipient recipient = new(name, contact.GetDeviceList().Ok().GetAccountFingerprint(), true);
                AccountContent copy = new(AccountContent.Bind(phone.Messaging.Suite, own, own), new byte[16], [stolen.GetDeviceList().Ok()], [], AccountContentKind.Copy, recipient, [1]);
                Assert.Equal(name, phone.Receive((await stolen.Messaging.SendAccountContent(phone.LocalAddress, copy.ToBytes())).Ok()).Ok().SentTo);
            }
        }

        /// <summary>The phone knows Bob from the server, and only the comparison from a laptop that is stolen later.</summary>
        [Fact]
        public void Verification_OfAStolenDevice_DoesNotCount()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            network.CreateAccount("bob");
            network.Introduce(phone, "bob", withSessions: false);
            network.Introduce(stolen, "bob");
            stolen.VerifySafetyNumber("bob", stolen.GetSafetyNumber("bob").Ok()).Ok();
            phone.Receive(MessageFor(stolen.Send("bob", [1]).Ok(), null, phone.DeviceId)).Ok();
            Assert.True(phone.IsVerified("bob"));
            phone.RemoveDevice(stolen.DeviceId).Ok();
            Assert.Equal(["bob"], phone.ListContacts());
            Assert.False(phone.IsVerified("bob"));
        }

        /// <summary>A device only passes on comparisons that happened on it. Otherwise one of a stolen device would live on with the name of another one.</summary>
        [Fact]
        public void Verification_IsNotPassedOnForOthers()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            laptop.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            network.CreateAccount("bob");
            network.Introduce(phone, "bob");
            network.Introduce(laptop, "bob");
            phone.VerifySafetyNumber("bob", phone.GetSafetyNumber("bob").Ok()).Ok();
            laptop.Receive(MessageFor(phone.Send("bob", [1]).Ok(), null, laptop.DeviceId)).Ok();
            Assert.True(laptop.IsVerified("bob"));
            tablet.Receive(MessageFor(laptop.Send("bob", [1]).Ok(), null, tablet.DeviceId)).Ok();
            Assert.False(tablet.IsVerified("bob"));
            tablet.Receive(MessageFor(phone.Send("bob", [1]).Ok(), null, tablet.DeviceId)).Ok();
            Assert.True(tablet.IsVerified("bob"));
        }

        /// <summary>The server gave the laptop the devices of a spy as the ones of Bob.</summary>
        [Fact]
        public void Copy_TellsThatTheOtherDeviceKnowsAnotherAccount()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            network.CreateAccount("bob");
            network.CreateAccount("spy");
            network.Introduce(phone, "bob");
            laptop.SetDevices("bob", network.DevicesOf("spy")).Ok();
            laptop.InitializeSession("bob", network.Id("spy", 1), network.BundleOf("spy", 1)).Ok();
            network.Connect(laptop, null);
            AccountMessage copy = phone.Receive(MessageFor(laptop.Send("bob", "secret"u8.ToArray()).Ok(), null, phone.DeviceId)).Ok();
            Assert.Equal("bob", copy.SentTo);
            Assert.True(copy.SentToAnotherAccount);

            // The same account with another name is no reason to worry. Here it has the local name.
            laptop.RemoveContact("bob").Ok();
            network.Introduce(laptop, "bob", withSessions: false);
            phone.RemoveContact("bob").Ok();
            phone.SetDevices("Bob (work)", network.DevicesOf("bob")).Ok();
            laptop.InitializeSession("bob", network.Id("bob", 1), network.BundleOf("bob", 1)).Ok();
            copy = phone.Receive(MessageFor(laptop.Send("bob", "hello"u8.ToArray()).Ok(), null, phone.DeviceId)).Ok();
            Assert.Equal("Bob (work)", copy.SentTo);
            Assert.False(copy.SentToAnotherAccount);
        }

        /// <summary>The new account of Bob is already known under another name.</summary>
        [Fact]
        public void TwoNames_ForOneAccountAreRefused()
        {
            using AccountNetwork network = new();
            using AccountNetwork later = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice", storage);
            network.CreateAccount("bob");
            later.CreateAccount("bob");
            network.Introduce(alice, "bob", withSessions: false);
            alice.SetDevices("bob", later.DevicesOf("bob")).Fails(CryptoErrorCode.IdentityChanged);
            alice.SetDevices("bob (new)", later.DevicesOf("bob")).Ok();
            string number = alice.GetPendingSafetyNumber("bob").Ok();
            alice.AcceptNewAccount("bob", number).Fails(CryptoErrorCode.InvalidArgument);
            using (AccountMessaging restarted = network.CreateDevice(storage.Copy()))
            {
                Assert.Equal(2, restarted.ListContacts().Count);
            }

            alice.RemoveContact("bob (new)").Ok();
            alice.AcceptNewAccount("bob", number).Ok();
            Assert.True(alice.IsVerified("bob"));
        }

        [Fact]
        public void LongNames_AreRefusedBeforeTheyCauseProblems()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            network.CreateAccount("bob");
            string longest = new('x', 4096);
            phone.SetDevices(longest + "x", network.DevicesOf("bob")).Fails(CryptoErrorCode.InvalidArgument);
            phone.SetDevices(new string('\u00fc', 2049), network.DevicesOf("bob")).Fails(CryptoErrorCode.InvalidArgument);
            phone.SetDevices(longest, network.DevicesOf("bob")).Ok();
            phone.InitializeSession(longest, network.Id("bob", 1), network.BundleOf("bob", 1)).Ok();
            network.Connect(phone, null);
            Assert.Equal(longest, laptop.Receive(MessageFor(phone.Send(longest, [1]).Ok(), null, laptop.DeviceId)).Ok().SentTo);
        }

        private static byte[] MessageFor(AccountSendResult sent, string? contact, uint deviceId)
        {
            return sent.Messages.Single(message => message.Recipient == new AccountDevice(contact, deviceId)).Message;
        }

        private static AccountMessaging Link(AccountNetwork network, AccountMessaging manager)
        {
            AccountMessaging device = network.CreateDevice();
            Add(manager, device);
            return device;
        }

        private static void Add(AccountMessaging manager, AccountMessaging device, bool canManageDevices = false)
        {
            device.CompleteLink(manager.AddDevice(device.CreateLinkRequest().Ok(), canManageDevices).Ok()).Ok();
        }

        private static AccountMessaging Open(TestClock clock)
        {
            return new AccountMessaging(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider, Clock = clock.Read });
        }

        /// <summary>Starts sessions where the application is told to do so.</summary>
        private static int Connect(AccountMessaging sender, string? contact, params AccountMessaging[] devices)
        {
            IReadOnlyList<AccountDevice> missing = sender.GetDevicesWithoutSession(contact).Ok();
            foreach (AccountDevice device in missing)
            {
                sender.InitializeSession(contact, device.DeviceId, devices.Single(other => other.DeviceId == device.DeviceId).CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            }

            return missing.Count;
        }

        /// <summary>Lets two devices exchange a message in each direction.</summary>
        private static void Talk(AccountMessaging first, string? nameOfSecond, AccountMessaging second, string? nameOfFirst)
        {
            if (!first.Messaging.HasSession(second.LocalAddress))
            {
                first.InitializeSession(nameOfSecond, second.DeviceId, second.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            }

            second.Receive(MessageFor(first.Send(nameOfSecond, [1]).Ok(), nameOfSecond, second.DeviceId)).Ok();
            first.Receive(MessageFor(second.Send(nameOfFirst, [2]).Ok(), nameOfFirst, first.DeviceId)).Ok();
        }

        /// <summary>A version is a time in milliseconds. This makes sure that the next change of another device is later.</summary>
        private static void Wait(AccountMessaging device)
        {
            while (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() <= device.GetDeviceList().Ok().Version)
            {
                Thread.Sleep(1);
            }
        }
    }
}
