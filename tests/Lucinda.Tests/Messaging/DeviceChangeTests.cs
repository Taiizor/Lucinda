// <copyright file="DeviceChangeTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.SenderKeys;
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

            // The others learn it from the phone, and never again accept the device.
            Assert.True(tablet.SetDevices(null, repaired).Ok());
            AccountMessaging carol = network.CreateAccount("carol");
            carol.SetDevices("alice", withStolen).Ok();
            Assert.Contains(new AccountDevice("alice", stolen.DeviceId), carol.GetDevicesWithoutSession("alice").Ok());
            Assert.True(carol.SetDevices("alice", repaired).Ok());
            Assert.DoesNotContain(new AccountDevice("alice", stolen.DeviceId), carol.GetDevicesWithoutSession("alice").Ok());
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
            network.CreateAccount("bob");
            network.LinkDevice("bob", network.DeviceOf("bob", 1));
            DeviceList bobWithLaptop = network.DevicesOf("bob");
            phone.SetDevices("bob", bobWithLaptop).Ok();
            network.DeviceOf("bob", 1).RemoveDevice(2).Ok();
            phone.SetDevices("bob", network.DeviceOf("bob", 1).GetDeviceList().Ok()).Ok();
            phone.RemoveDevice(stolen.DeviceId).Ok();

            AccountMessaging device = network.CreateDevice();
            if (fromBackup)
            {
                using RecoveryKey key = RecoveryKey.Generate();
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, withStolen, [stolen.DeviceId]).Fails(CryptoErrorCode.UnknownDevice);

                // Now the list of the server is the latest one, but the backup knows better which device was removed.
                DeviceList latest = WithDevice(phone, phone.GetDeviceList().Ok(), withStolen.FindIdentity(2)!);
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, latest, [latest.Devices[^1]]).Fails(CryptoErrorCode.UnknownDevice);
                device.RestoreBackup(phone.CreateBackup(key).Ok(), key, withStolen).Ok();
            }
            else
            {
                device.CompleteLink(phone.AddDevice(device.CreateLinkRequest().Ok(), canManageDevices: true).Ok()).Ok();
            }

            // Another device with the account key, which has an old list, adds the removed devices. They even get a new number.
            IReadOnlyList<AccountDevice> others = device.GetDevicesWithoutSession(null).Ok();
            Assert.True(device.SetDevices(null, WithDevice(phone, device.GetDeviceList().Ok(), withStolen.FindIdentity(2)!)).Ok());
            Assert.Equal(others, device.GetDevicesWithoutSession(null).Ok());
            AccountMessaging bob = network.DeviceOf("bob", 1);
            Assert.True(device.SetDevices("bob", WithDevice(bob, bob.GetDeviceList().Ok(), bobWithLaptop.FindIdentity(2)!)).Ok());
            Assert.Equal([new AccountDevice("bob", 1)], device.GetDevicesWithoutSession("bob").Ok());
        }

        [Fact]
        public void RemovedDevice_IsNotAddedAgainWithItsOldIdentity()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.CreateDevice();
            byte[] request = laptop.CreateLinkRequest().Ok();
            phone.AddDevice(request).Ok();
            phone.RemoveDevice(2).Ok();
            phone.AddDevice(request).Fails(CryptoErrorCode.InvalidArgument);
            Assert.False(phone.RemoveDevice(2).Ok());
        }

        /// <summary>
        /// Two devices that manage the account add one at the same time, and both get the number 3. The later list wins. The device that lost must notice it, and nobody may mistake it
        /// for the other one.
        /// </summary>
        [Fact]
        public async Task SameNumber_ForTwoDevicesIsNotMistaken()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging lost = Link(network, phone);
            network.Upload("alice", phone);
            network.Upload("alice", lost);
            network.Introduce(bob, "alice");
            network.Introduce(lost, "bob");
            using GroupSession group = network.CreateGroup(bob);
            using GroupSession groupOfLost = network.CreateGroup(lost);
            bob.UpdateGroup(group, ["alice"]).Ok();
            lost.UpdateGroup(groupOfLost, ["bob"]).Ok();
            bob.Receive(MessageFor(lost.SendGroupKey(groupOfLost).Ok(), "bob", 1), _ => group).Ok();
            byte[] fromLost = lost.Send("bob", [1]).Ok().Messages.First(message => message.Recipient.Contact != null).Message;
            group.Decrypt(groupOfLost.Encrypt([1]).Ok()).Ok();

            Wait(phone);
            AccountMessaging winner = Link(network, tablet);
            Assert.Equal(3u, lost.DeviceId);
            Assert.Equal(lost.LocalAddress, winner.LocalAddress);
            DeviceList latest = tablet.GetDeviceList().Ok();

            // In its session, the device that lost shows the list in which its number belongs to the other one.
            byte[] binding = AccountContent.Bind(bob.Messaging.Suite, latest.GetAccountFingerprint(), bob.GetDeviceList().Ok().GetAccountFingerprint());
            AccountContent content = new(binding, 0, latest, AccountContentKind.Data, null, [1]);
            bob.Receive((await lost.Messaging.SendAccountContent(bob.LocalAddress, content.ToBytes())).Ok()).Fails(CryptoErrorCode.UnknownDevice);
            Assert.True(bob.SetDevices("alice", latest).Ok());
            Assert.True(bob.Receive(fromLost).IsFailure);
            Assert.Contains(new AccountDevice("alice", 3), bob.GetDevicesWithoutSession("alice").Ok());

            // The device that lost has confirmed the list of Bob, but the other one does not have it yet.
            bob.InitializeSession("alice", 3, winner.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            byte[] fromBob = MessageFor(bob.Send("alice", [1]).Ok(), "alice", 3);
            Assert.NotNull(winner.IdentifySender(fromBob).Ok().Devices);

            // The group has the same address, but another device.
            bob.SendGroupKey(group).Fails(CryptoErrorCode.UnknownDevice);
            using GroupSession stored = Reload(group);
            winner.SetDevices("bob", network.DevicesOf("bob")).Ok();
            winner.InitializeSession("bob", 1, network.BundleOf("bob", 1)).Ok();
            using GroupSession groupOfWinner = network.CreateGroup(winner);
            groupOfWinner.AddParticipant(bob.LocalAddress).Ok();
            byte[] key = winner.SendGroupKey(groupOfWinner).Ok().Messages.Single().Message;
            bob.Receive(key, _ => stored).Fails(CryptoErrorCode.NotAMember);
            Assert.True(bob.UpdateGroup(stored, ["alice"]).Ok());
            bob.Receive(key, _ => stored).Ok();
            stored.Decrypt(groupOfWinner.Encrypt([3]).Ok()).Ok();
            Assert.True(stored.IsRekeyRequired);
            Assert.True(stored.HasParticipant(winner.LocalAddress));
            Assert.True(stored.Decrypt(groupOfLost.Encrypt([2]).Ok()).IsFailure);
            Assert.False(bob.UpdateGroup(Reload(stored), ["alice"]).Ok());

            // The device itself compares its identity, and not only its number.
            Assert.True(lost.SetDevices(null, latest).Ok());
            Assert.True(lost.IsRemoved);
            Assert.False(lost.HasAccount);
            lost.Send("bob", [1]).Fails(CryptoErrorCode.UnknownDevice);
            Assert.True(winner.HasAccount);

            static GroupSession Reload(GroupSession session)
            {
                byte[] state = session.ExportState(MessagingUser.StorageKey).Ok();
                return GroupSession.ImportState(state, MessagingUser.StorageKey, new GroupSessionOptions { CryptoProvider = TestSetup.DefaultProvider }).Ok();
            }
        }

        /// <summary>The contact is deleted first, and then the sessions with its devices.</summary>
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
                Assert.Equal(2 * restarted.ListContacts().Count, restarted.Messaging.ListPeers().Count);
            }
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
            bob.RemoveDevice(2).Ok();
            byte[] message = MessageFor(bob.Send("alice", "My laptop was stolen"u8.ToArray()).Ok(), "alice", 1);
            byte[] next = MessageFor(bob.Send("alice", "Did you read that?"u8.ToArray()).Ok(), "alice", 1);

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
                Assert.DoesNotContain(restarted.Send("bob", [1]).Ok().Messages, sent => sent.Recipient == new AccountDevice("bob", 2));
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
                bob.RemoveDevice(2).Ok();
                byte[] message = MessageFor(bob.Send("alice", [1]).Ok(), "alice", 1);
                byte[] next = MessageFor(bob.Send("alice", [2]).Ok(), "alice", 1);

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
                bob.RemoveDevice(2).Ok();
                Retry(() => phone.SetDevices("bob", bob.GetDeviceList().Ok()));
                Retry(() => phone.RemoveDevice(2));
                Assert.False(phone.SetDevices("bob", bob.GetDeviceList().Ok()).Ok());
                Assert.False(phone.RemoveDevice(2).Ok());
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
            withLaptop.RestoreBackup(backup, recoveryKey, null, [2]).Ok();
            AccountMessaging withoutLaptop = network.CreateDevice();
            withoutLaptop.RestoreBackup(backup, recoveryKey, null).Ok();
            Assert.True(early.IsVerified("carol"));
            Assert.True(withLaptop.IsVerified("carol"));
            Assert.False(withoutLaptop.IsVerified("carol"));

            // What the user does on this device counts more.
            phone.VerifySafetyNumber("bob", phone.GetSafetyNumber("bob").Ok()).Ok();
            phone.RemoveDevice(2).Ok();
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
                AccountContent copy = new(AccountContent.Bind(phone.Messaging.Suite, own, own), 0, stolen.GetDeviceList().Ok(), AccountContentKind.Copy, recipient, [1]);
                Assert.Equal(name, phone.Receive((await stolen.Messaging.SendAccountContent(phone.LocalAddress, copy.ToBytes())).Ok()).Ok().SentTo);
            }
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
            laptop.InitializeSession("bob", 1, network.BundleOf("spy", 1)).Ok();
            network.Connect(laptop, null);
            AccountMessage copy = phone.Receive(MessageFor(laptop.Send("bob", "secret"u8.ToArray()).Ok(), null, 1)).Ok();
            Assert.Equal("bob", copy.SentTo);
            Assert.True(copy.SentToAnotherAccount);

            // The same account with another name is no reason to worry. Here it has the local name.
            laptop.RemoveContact("bob").Ok();
            network.Introduce(laptop, "bob", withSessions: false);
            phone.RemoveContact("bob").Ok();
            phone.SetDevices("Bob (work)", network.DevicesOf("bob")).Ok();
            laptop.InitializeSession("bob", 1, network.BundleOf("bob", 1)).Ok();
            copy = phone.Receive(MessageFor(laptop.Send("bob", "hello"u8.ToArray()).Ok(), null, 1)).Ok();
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
            phone.InitializeSession(longest, 1, network.BundleOf("bob", 1)).Ok();
            network.Connect(phone, null);
            Assert.Equal(longest, laptop.Receive(MessageFor(phone.Send(longest, [1]).Ok(), null, 2)).Ok().SentTo);
        }

        private static byte[] MessageFor(AccountSendResult sent, string? contact, uint deviceId)
        {
            return sent.Messages.Single(message => message.Recipient == new AccountDevice(contact, deviceId)).Message;
        }

        private static AccountMessaging Link(AccountNetwork network, AccountMessaging manager)
        {
            AccountMessaging device = network.CreateDevice();
            device.CompleteLink(manager.AddDevice(device.CreateLinkRequest().Ok()).Ok()).Ok();
            return device;
        }

        /// <summary>A version is a time in milliseconds. This makes sure that the next change of another device is later.</summary>
        private static void Wait(AccountMessaging device)
        {
            while (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() <= device.GetDeviceList().Ok().Version)
            {
                Thread.Sleep(1);
            }
        }

        /// <summary>Returns a list with one more device that the manager would refuse to add itself.</summary>
        private static DeviceList WithDevice(AccountMessaging manager, DeviceList list, byte[] identity)
        {
            using AsymmetricKeyPair key = manager.GetAccountKey();
            return list.Add(manager.Messaging.Suite, key, identity, DateTimeOffset.UtcNow.AddHours(1).ToUnixTimeMilliseconds());
        }
    }
}
