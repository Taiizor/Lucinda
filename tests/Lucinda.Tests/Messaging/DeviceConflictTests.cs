// <copyright file="DeviceConflictTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>Several devices change the list of an account, and something goes wrong at the same time.</summary>
    public class DeviceConflictTests
    {
        private const CipherSuite Classical = CipherSuite.ClassicalP384;

        /// <summary>The clock of the new phone is behind, or the one of the old phone was ahead. Later the server shows the list with the laptop that was removed.</summary>
        [Theory]
        [InlineData(0)]
        [InlineData(-120)]
        public void StolenDevice_DoesNotComeBackBecauseOfAWrongClock(int minutes)
        {
            TestClock time = new();
            using AccountMessaging phone = Open(() => time.Now);
            using AccountMessaging stolen = Open(() => time.Now);
            using AccountMessaging restored = Open(() => time.Now.AddMinutes(minutes));
            phone.CreateAccount().Ok();
            time.Advance(TimeSpan.FromMinutes(10));
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            DeviceList old = phone.GetDeviceList().Ok();
            Link(phone, stolen);
            DeviceList withStolen = phone.GetDeviceList().Ok();
            time.Advance(TimeSpan.FromMinutes(10));
            phone.RemoveDevice(stolen.DeviceId).Ok();
            time.Advance(TimeSpan.FromMinutes(10));
            restored.RestoreBackup(backup, key, old).Ok();
            restored.SetDevices(null, withStolen).Ok();
            Assert.Equal([restored.DeviceId], restored.GetDeviceList().Ok().Devices);
            Assert.Empty(restored.GetDevicesWithoutSession(null).Ok());
        }

        /// <summary>
        /// The tablet removes a stolen laptop, and then gets lost itself. Only Bob has its list. His disk is full when he passes it on, or the phone refuses the message, or a third list arrives before.
        /// </summary>
        [Theory]
        [InlineData(false, false, false)]
        [InlineData(true, false, false)]
        [InlineData(false, true, false)]
        [InlineData(false, false, true)]
        public void Removal_ThatOnlyAContactKnows_IsNotLost(bool isDiskFull, bool isRefused, bool hasThirdList)
        {
            using AccountNetwork network = new(Classical);
            TestStorage storage = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging computer = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob", storage);
            network.Introduce(bob, "alice");
            network.Introduce(phone, "bob");
            Talk(phone, "bob", bob, "alice");
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            computer.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            tablet.RemoveDevice(stolen.DeviceId).Ok();
            Wait(tablet);
            AccountMessaging watch = Link(computer, network.CreateDevice());
            Wait(computer);
            phone.RemoveDevice(tablet.DeviceId).Ok();
            bob.Receive(MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId)).Ok();
            bob.SetDevices("alice", tablet.GetDeviceList().Ok()).Ok();
            if (hasThirdList)
            {
                bob.SetDevices("alice", computer.GetDeviceList().Ok()).Ok();
            }

            bob.Receive(MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId)).Ok();
            phone.Receive(MessageFor(bob.Send("alice", [1]).Ok(), "alice", phone.DeviceId)).Ok();
            bob.Receive(MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId)).Ok();
            if (isDiskFull)
            {
                storage.WritesUntilFailure = 1;
                bob.Send("alice", [2]).Fails(CryptoErrorCode.StorageFailed);
                storage.WritesUntilFailure = int.MaxValue;
            }

            if (isRefused)
            {
                // The sender key of a group that the phone has left. The lists in the message count nevertheless.
                using GroupSession group = network.CreateGroup(bob);
                bob.UpdateGroup(group, ["alice"]).Ok();
                phone.Receive(MessageFor(bob.SendGroupKey(group).Ok(), "alice", phone.DeviceId), _ => null).Fails(CryptoErrorCode.NotAMember);
                Assert.DoesNotContain(new AccountDevice(null, stolen.DeviceId), phone.GetDevicesWithoutSession(null).Ok());
            }

            for (int i = 0; i < 2; i++)
            {
                phone.Receive(MessageFor(bob.Send("alice", [2]).Ok(), "alice", phone.DeviceId)).Ok();
                bob.Receive(MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId)).Ok();
            }

            uint[] expected = [.. new[] { phone, computer }.Concat(hasThirdList ? [watch] : []).Select(device => device.DeviceId).OrderBy(id => id)];
            Assert.Equal(expected, phone.GetDeviceList().Ok().Devices.OrderBy(id => id));
            Assert.Equal(expected, GetDevices(network, bob, "alice"));
        }

        /// <summary>Three managers add a device each, and the phone gets two of the lists in one message.</summary>
        [Fact]
        public void ThreeLists_AreCombined()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging computer = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            DeviceList common = phone.GetDeviceList().Ok();
            Array.ForEach([tablet, computer, laptop], device => device.SetDevices(null, common).Ok());
            Talk(phone, null, laptop, null);
            List<AccountMessaging> added = [];
            foreach (AccountMessaging manager in new[] { tablet, computer, phone })
            {
                added.Add(Link(manager, network.CreateDevice()));
                Wait(manager);
            }

            laptop.SetDevices(null, tablet.GetDeviceList().Ok()).Ok();
            laptop.SetDevices(null, computer.GetDeviceList().Ok()).Ok();
            phone.Receive(MessageFor(laptop.Send(null, [1]).Ok(), null, phone.DeviceId)).Ok();
            uint[] expected = [.. added.Concat([phone, tablet, computer, laptop]).Select(device => device.DeviceId).OrderBy(id => id)];
            Assert.Equal(expected, phone.GetDeviceList().Ok().Devices.OrderBy(id => id));
            foreach (AccountMessaging device in added.Concat([tablet, computer, laptop]))
            {
                device.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
                Assert.False(device.IsRemoved);
            }
        }

        /// <summary>The phone and the tablet add a device at the same time. Bob does not lose a group message that is under way, whatever list he knows.</summary>
        [Fact]
        public void GroupMessage_OfADeviceInTheOtherList_IsNotLost()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging watch = network.LinkDevice("alice", tablet);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice", withSessions: false);
            network.Introduce(watch, "bob", withSessions: false);
            watch.InitializeSession("bob", bob.DeviceId, network.BundleOf("bob", 1)).Ok();
            using GroupSession groupOfWatch = network.CreateGroup(watch);
            using GroupSession groupOfBob = network.CreateGroup(bob);
            watch.UpdateGroup(groupOfWatch, ["bob"]).Ok();
            bob.UpdateGroup(groupOfBob, ["alice"]).Ok();
            bob.Receive(MessageFor(watch.SendGroupKey(groupOfWatch).Ok(), "bob", bob.DeviceId), _ => groupOfBob).Ok();
            Wait(tablet);
            Link(phone, network.CreateDevice());
            byte[] underWay = groupOfWatch.Encrypt([2]).Ok();
            Assert.True(bob.SetDevices("alice", phone.GetDeviceList().Ok()).Ok());
            Assert.True(bob.UpdateGroup(groupOfBob, ["alice"]).Ok());
            Assert.Equal([2], groupOfBob.Decrypt(underWay).Ok().Data);
        }

        /// <summary>The tablet knows Bob only from a laptop that was stolen, so it forgets his name with the laptop. The group must not stay open for the thief because of that.</summary>
        [Fact]
        public void Group_LosesARemovedDevice_AlsoWhenAnotherNameIsUnknown()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            tablet.SetDevices(null, network.DevicesOf("alice")).Ok();
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(stolen, "bob");
            tablet.Receive(MessageFor(stolen.Send("bob", [1]).Ok(), null, tablet.DeviceId)).Ok();
            network.Introduce(bob, "alice");
            tablet.Receive(MessageFor(bob.Send("alice", [1]).Ok(), "alice", tablet.DeviceId)).Ok();
            using GroupSession group = network.CreateGroup(tablet);
            tablet.UpdateGroup(group, ["bob"]).Ok();
            group.Encrypt([1]).Ok();
            phone.RemoveDevice(stolen.DeviceId).Ok();
            Assert.True(tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok());
            tablet.UpdateGroup(group, ["bob"]).Fails(CryptoErrorCode.NoSession);
            Assert.False(group.HasParticipant(stolen.LocalAddress));
            group.Encrypt([5]).Fails(CryptoErrorCode.RekeyRequired);

            // Bob stays a member, and everything goes on when his name is confirmed.
            Assert.True(group.HasParticipant(bob.LocalAddress));
            tablet.SetDevices("bob", network.DevicesOf("bob")).Ok();
            tablet.UpdateGroup(group, ["bob"]).Ok();
            Assert.Equal([phone.LocalAddress, bob.LocalAddress], group.GetParticipants().OrderBy(address => address == bob.LocalAddress));
        }

        [Fact]
        public void AddedDevice_IsReportedOnceMoreForTheGroups()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            Link(phone, network.CreateDevice());
            DeviceList list = phone.GetDeviceList().Ok();
            Assert.True(phone.SetDevices(null, list).Ok());
            Assert.False(phone.SetDevices(null, list).Ok());
        }

        /// <summary>The account has removed more devices than a list can name. Nobody signs new lists without a reason, and the contact does not get the lists again and again.</summary>
        [Fact]
        public void ManyRemovals_DoNotLeadToEndlessChanges()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging browser = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob");
            DeviceList full = Sign(phone, 1, [phone, tablet, browser], [], 256);
            phone.SetDevices(null, full).Ok();
            tablet.SetDevices(null, full).Ok();
            network.Upload("alice", phone);
            network.Introduce(bob, "alice");
            network.Introduce(phone, "bob");
            phone.RemoveDevice(browser.DeviceId).Ok();
            byte[] id = phone.GetDeviceList().Ok().Id;
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            Assert.Equal(id, tablet.GetDeviceList().Ok().Id);
            Assert.False(phone.SetDevices(null, full).Ok());
            for (int i = 0; i < 4; i++)
            {
                byte[] message = MessageFor(phone.Send("bob", [1]).Ok(), "bob", bob.DeviceId);
                bob.Receive(message).Ok();
                Assert.False(phone.Receive(MessageFor(bob.Send("alice", [1]).Ok(), "alice", phone.DeviceId)).Ok().OwnDevicesChanged);
                Assert.True(i < 1 || message.Length < 2500, $"Message {i} has {message.Length} bytes.");
            }

            Assert.Equal(id, phone.GetDeviceList().Ok().Id);
            Assert.DoesNotContain(browser.DeviceId, GetDevices(network, bob, "alice"));
        }

        /// <summary>The disk is full at some point. When the account is restored, the application gets its data, and otherwise it can try it again.</summary>
        [Fact]
        public void Restore_WithAFullDiskCanBeRepeated()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(laptop, "bob");
            phone.Receive(MessageFor(laptop.Send("bob", [1]).Ok(), null, phone.DeviceId)).Ok();
            Assert.Equal(["bob"], phone.ListContacts());
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key, [1, 2, 3]).Ok();
            TestStorage storage = new() { StaysFull = true };
            using AccountMessaging device = network.CreateDevice(storage);
            CryptoResult<RestoredBackup> result;
            int writes = 0;
            do
            {
                storage.WritesUntilFailure = writes++;
                result = device.RestoreBackup(backup, key, null);
                storage.WritesUntilFailure = int.MaxValue;
                Assert.True(result.IsSuccess || result.ErrorCode == CryptoErrorCode.StorageFailed);
            }
            while (result.IsFailure);

            Assert.True(writes > 3);
            Assert.Equal([1, 2, 3], result.Value.ApplicationData);

            // Nobody else has reported Bob.
            using AccountMessaging restarted = network.CreateDevice(storage);
            Assert.Empty(restarted.ListContacts());
        }

        /// <summary>The tablet has added the watch, but the answer got lost. The phone knows the list of the tablet already, and the user scans the code again.</summary>
        [Fact]
        public void DeviceOfTheOtherList_CanBeAddedAgain()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging phone = network.CreateAccount("alice", storage);
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            using AccountMessaging watch = network.CreateDevice();
            byte[] request = watch.CreateLinkRequest().Ok();
            tablet.AddDevice(request).Ok();
            Wait(tablet);
            Link(phone, network.CreateDevice());
            storage.WritesUntilFailure = 1;
            phone.SetDevices(null, tablet.GetDeviceList().Ok()).Fails(CryptoErrorCode.StorageFailed);
            storage.WritesUntilFailure = int.MaxValue;
            watch.CompleteLink(phone.AddDevice(request).Ok()).Ok();
            Assert.Equal(3, watch.GetDevicesWithoutSession(null).Ok().Count);
        }

        /// <summary>A stolen laptop has invented contacts. Nothing stays of them when it is removed, because nobody has written in their name.</summary>
        [Fact]
        public async Task InventedContacts_DoNotStayInTheStorage()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging phone = network.CreateAccount("alice", storage);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            network.Connect(stolen, null);
            int before = storage.Records.Count;
            byte[] own = phone.GetDeviceList().Ok().GetAccountFingerprint();
            for (byte i = 0; i < 5; i++)
            {
                CopiedRecipient recipient = new($"contact {i}", [i, .. new byte[63]], false);
                AccountContent copy = new(AccountContent.Bind(phone.Messaging.Suite, own, own), new byte[16], [], [], AccountContentKind.Copy, recipient, [1]);
                phone.Receive((await stolen.Messaging.SendAccountContent(phone.LocalAddress, copy.ToBytes())).Ok()).Ok();
            }

            Assert.Equal(5, phone.ListContacts().Count);
            phone.RemoveDevice(stolen.DeviceId).Ok();
            Assert.Empty(phone.ListContacts());
            Assert.Equal(before, storage.Records.Count);
        }

        /// <summary>
        /// The phone has removed a stolen laptop, and the tablet does not know it yet. The thief has the new list, and puts it into a message with an invented contact. Nothing of the message may count.
        /// </summary>
        [Fact]
        public async Task RemovedDevice_CannotHideWhoHasInventedAContact()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            tablet.SetDevices(null, phone.GetDeviceList().Ok()).Ok();
            stolen.InitializeSession(null, tablet.DeviceId, tablet.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            byte[] own = phone.GetDeviceList().Ok().GetAccountFingerprint();
            phone.RemoveDevice(stolen.DeviceId).Ok();
            CopiedRecipient recipient = new("carol", new byte[64], true);
            AccountContent copy = new(AccountContent.Bind(phone.Messaging.Suite, own, own), new byte[16], [], [phone.GetDeviceList().Ok()], AccountContentKind.Copy, recipient, [1]);
            byte[] message = (await stolen.Messaging.SendAccountContent(tablet.LocalAddress, copy.ToBytes())).Ok();
            tablet.Receive(message).Fails(CryptoErrorCode.UnknownDevice);
            Assert.Empty(tablet.ListContacts());

            // The list is right, so the tablet knows now that the laptop is gone.
            Assert.Equal([new AccountDevice(null, phone.DeviceId)], tablet.GetDevicesWithoutSession(null).Ok());
        }

        /// <summary>Two lists together have more devices than an account can have. Nobody combines them, but everything else goes on, and the user can remove one.</summary>
        [Fact]
        public void TooManyDevicesInTwoLists_BlockNothing()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            phone.SetDevices(null, Sign(phone, 2, [phone], [.. Enumerable.Range(1, 99)])).Ok();
            DeviceList other = Sign(phone, 1, [phone], [200, 201]);
            Assert.True(phone.SetDevices(null, other).Ok());
            Assert.False(phone.SetDevices(null, other).Ok());
            Assert.Equal(99, phone.GetDevicesWithoutSession(null).Ok().Count);
            phone.AddDevice(network.CreateDevice().CreateLinkRequest().Ok()).Fails(CryptoErrorCode.InvalidArgument);

            // Every place that becomes free goes to a device that waits for it.
            Assert.True(phone.RemoveDevice(Invented(5).DeviceId).Ok());
            Assert.Equal(99, phone.GetDevicesWithoutSession(null).Ok().Count);
            Assert.True(phone.RemoveDevice(Invented(6).DeviceId).Ok());
            Assert.Equal(100, phone.GetDeviceList().Ok().Devices.Count);
            Assert.Equal(
                Enumerable.Range(1, 99).Except([5, 6]).Concat([200, 201]).Select(i => Invented(i).DeviceId).Append(phone.DeviceId).ToHashSet(),
                phone.GetDeviceList().Ok().Devices.ToHashSet());
        }

        /// <summary>A contact signs many lists with different devices. Nobody needs sessions with more devices than an account can have.</summary>
        [Fact]
        public void ContactWithManyLists_HasALimitedNumberOfDevices()
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging mallory = network.CreateAccount("mallory");
            AccountMessaging bob = network.CreateAccount("bob");
            for (int i = 1; i <= 12; i++)
            {
                bob.SetDevices("mallory", Sign(mallory, i, [mallory], [.. Enumerable.Range(i * 100, 99)])).Ok();
            }

            Assert.Equal(DeviceList.MaxDevices, bob.GetDevicesWithoutSession("mallory").Ok().Count);
            Assert.Equal(DeviceList.MaxDevices, GetDevices(network, bob, "mallory").Length);
        }

        /// <summary>
        /// The phone has removed so many devices that the account starts again, and the last one is a stolen laptop. The tablet does not know this, removes its own one later, and starts the account again as
        /// well. Its list contains the laptop, and counts more.
        /// </summary>
        [Theory]
        [InlineData(200, false)]
        [InlineData(255, false)]
        [InlineData(256, false)]
        [InlineData(200, true)]
        [InlineData(256, true)]
        public void NewStarts_OfTwoDevices_DoNotBringARemovedOneBack(int removedBefore, bool isRestored)
        {
            using AccountNetwork network = new(Classical);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging tablet = network.LinkDevice("alice", phone, canManageDevices: true);
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging[] watches = [network.LinkDevice("alice", phone), network.LinkDevice("alice", phone), network.LinkDevice("alice", phone)];
            DeviceList full = Sign(phone, 1, [phone, tablet, stolen, .. watches], [], removedBefore);
            AccountMessaging bob = network.CreateAccount("bob");
            bob.SetDevices("alice", full).Ok();
            phone.SetDevices(null, full).Ok();
            tablet.SetDevices(null, full).Ok();
            List<DeviceList> lists = [];
            AccountMessaging manager = phone;
            uint[] expected = [phone.DeviceId, tablet.DeviceId];
            if (isRestored)
            {
                // The user has lost the phone, and does not keep the laptop.
                using RecoveryKey key = RecoveryKey.Generate();
                manager = network.CreateDevice();
                manager.RestoreBackup(phone.CreateBackup(key).Ok(), key, full, [tablet.DeviceId, .. watches.Select(watch => watch.DeviceId)]).Ok();
                expected = [tablet.DeviceId];
                lists.Add(manager.GetDeviceList().Ok());
            }
            else
            {
                phone.RemoveDevice(stolen.DeviceId).Ok();
                lists.Add(phone.GetDeviceList().Ok());
                phone.RemoveDevice(watches[0].DeviceId).Ok();
                lists.Add(phone.GetDeviceList().Ok());
            }

            Wait(manager);
            tablet.RemoveDevice(watches[1].DeviceId).Ok();
            tablet.RemoveDevice(watches[2].DeviceId).Ok();
            lists.Add(tablet.GetDeviceList().Ok());
            lists.ForEach(list => bob.SetDevices("alice", list).Ok());
            tablet.SetDevices(null, manager.GetDeviceList().Ok()).Ok();
            manager.SetDevices(null, tablet.GetDeviceList().Ok()).Ok();
            if (isRestored && removedBefore == 256)
            {
                // The tablet has started the account again without the restored phone, which needs another link.
                Assert.True(manager.IsRemoved);
            }
            else
            {
                tablet.SetDevices(null, manager.GetDeviceList().Ok()).Ok();
                Assert.Equal(tablet.GetDeviceList().Ok().Id, manager.GetDeviceList().Ok().Id);
            }

            foreach (IEnumerable<uint> devices in new[] { tablet.GetDeviceList().Ok().Devices, bob.GetDevicesWithoutSession("alice").Ok().Select(device => device.DeviceId) })
            {
                Assert.DoesNotContain(stolen.DeviceId, devices);
                Assert.All(expected, device => Assert.Contains(device, devices));
                Assert.Equal(!isRestored, devices.Contains(phone.DeviceId));
            }
        }

        private static DeviceEntry Invented(int number)
        {
            return new DeviceEntry([.. BitConverter.GetBytes(number + 1000), .. new byte[60]]);
        }

        /// <summary>Signs a list that is some milliseconds newer than the one of the manager.</summary>
        private static DeviceList Sign(AccountMessaging manager, long difference, AccountMessaging[] devices, int[] invented, int removed = 0)
        {
            using AsymmetricKeyPair key = manager.GetAccountKey();
            DeviceList list = manager.GetDeviceList().Ok();
            return DeviceList.Sign(
                manager.Messaging.Suite,
                key,
                list.Version + difference,
                list.Start,
                [.. devices.Select(device => new DeviceEntry(device.Messaging.LocalIdentity!.Digest)), .. invented.Select(Invented)],
                Enumerable.Range(5000, removed).Select(number => DeviceEntry.GetRemovedId(Invented(number).IdentityDigest)));
        }

        private static uint[] GetDevices(AccountNetwork network, AccountMessaging device, string contact)
        {
            using GroupSession group = network.CreateGroup(device);
            device.UpdateGroup(group, [contact]).Ok();
            return [.. group.GetParticipants().Select(address => device.Resolve(address)!).Where(member => member.Contact == contact).Select(member => member.DeviceId).OrderBy(id => id)];
        }

        private static byte[] MessageFor(AccountSendResult sent, string? contact, uint deviceId)
        {
            return sent.Messages.Single(message => message.Recipient == new AccountDevice(contact, deviceId)).Message;
        }

        private static AccountMessaging Open(Func<DateTimeOffset> clock)
        {
            return new AccountMessaging(new SecureMessagingOptions { Suite = Classical, CryptoProvider = TestSetup.DefaultProvider, Clock = clock });
        }

        private static AccountMessaging Link(AccountMessaging manager, AccountMessaging device)
        {
            device.CompleteLink(manager.AddDevice(device.CreateLinkRequest().Ok()).Ok()).Ok();
            return device;
        }

        private static void Talk(AccountMessaging first, string? nameOfSecond, AccountMessaging second, string? nameOfFirst)
        {
            if (!first.Messaging.HasSession(second.LocalAddress))
            {
                first.InitializeSession(nameOfSecond, second.DeviceId, second.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            }

            second.Receive(MessageFor(first.Send(nameOfSecond, [1]).Ok(), nameOfSecond, second.DeviceId)).Ok();
            first.Receive(MessageFor(second.Send(nameOfFirst, [2]).Ok(), nameOfFirst, first.DeviceId)).Ok();
        }

        private static void Wait(AccountMessaging device)
        {
            while (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() <= device.GetDeviceList().Ok().Version)
            {
                Thread.Sleep(1);
            }
        }
    }
}
