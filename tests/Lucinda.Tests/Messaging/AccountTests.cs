// <copyright file="AccountTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>Users with several devices, and a server that may be malicious.</summary>
    public class AccountTests
    {
        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Message_ReachesAllDevicesOfBothUsers(CipherSuite suite, string provider)
        {
            using AccountNetwork network = new(suite, provider);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            AccountMessaging bobPhone = network.CreateAccount("bob");
            AccountMessaging bobLaptop = network.LinkDevice("bob", bobPhone);
            AccountMessaging bobTablet = network.LinkDevice("bob", bobPhone);
            Assert.Equal([phone.DeviceId, laptop.DeviceId], phone.GetDeviceList().Ok().Devices);
            Assert.False(laptop.CanManageDevices);

            network.Introduce(phone, "bob");
            network.Send(phone, "bob", "Hi Bob");
            foreach (AccountMessaging device in new[] { bobPhone, bobLaptop, bobTablet })
            {
                AccountMessage message = network.ReceiveOne(device);
                Assert.Equal(network.Device("alice", 1), message.Sender);
                Assert.Equal("Hi Bob", Encoding.UTF8.GetString(message.Data));
                Assert.Null(message.SentTo);
            }

            AccountMessage copy = network.ReceiveOne(laptop);
            Assert.Equal(new AccountDevice(null, phone.DeviceId), copy.Sender);
            Assert.Equal("Hi Bob", Encoding.UTF8.GetString(copy.Data));
            Assert.Equal("bob", copy.SentTo);

            // The laptop of Bob answers. It learned about both devices of Alice from the message.
            network.Send(bobLaptop, "alice", "Hi Alice");
            Assert.Equal(network.Device("bob", 2), network.ReceiveOne(phone).Sender);
            Assert.Equal(network.Device("bob", 2), network.ReceiveOne(laptop).Sender);
            Assert.Equal("alice", network.ReceiveOne(bobPhone).SentTo);
            Assert.Equal("alice", network.ReceiveOne(bobTablet).SentTo);
        }

        [Fact]
        public void SafetyNumber_BelongsToTheAccount()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(alice, "bob");
            network.Introduce(bob, "alice");
            string number = alice.GetSafetyNumber("bob").Ok();
            Assert.Equal(number, bob.GetSafetyNumber("alice").Ok());
            alice.VerifySafetyNumber("bob", "12345").Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.False(alice.IsVerified("bob"));
            alice.VerifySafetyNumber("bob", number).Ok();

            AccountMessaging bobLaptop = network.LinkDevice("bob", bob);
            AccountMessaging aliceLaptop = network.LinkDevice("alice", alice);
            Assert.True(alice.SetDevices("bob", network.DevicesOf("bob")).Ok());
            Assert.False(alice.SetDevices("bob", network.DevicesOf("bob")).Ok());
            Assert.True(alice.IsVerified("bob"));
            Assert.All([alice.GetSafetyNumber("bob"), aliceLaptop.GetSafetyNumber("bob"), bobLaptop.GetSafetyNumber("alice")], other => Assert.Equal(number, other.Ok()));

            // The contacts came with the link, and with them that Alice has compared the number.
            Assert.True(aliceLaptop.IsVerified("bob"));
        }

        [Fact]
        public void Server_CannotInsertADevice()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            using SecureMessaging spy = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            spy.CreateIdentity().Ok();
            network.Introduce(alice, "bob", withSessions: false);

            // The server gives out a bundle of its own.
            alice.InitializeSession("bob", network.Id("bob", 1), spy.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            alice.InitializeSession("bob", bob.DeviceId ^ 1, spy.CreatePreKeyBundle().Ok()).Fails(CryptoErrorCode.UnknownDevice);

            // It changes the list, or claims another account.
            byte[] list = network.DevicesOf("bob").ToBytes();
            byte[] changed = [.. list];
            changed[^4700] ^= 1;
            CryptoResult<DeviceList> parsed = DeviceList.FromBytes(changed);
            Assert.True(parsed.IsFailure || alice.SetDevices("bob", parsed.Value).IsFailure);
            for (int position = 0; position < list.Length; position += 131)
            {
                changed = [.. list];
                changed[position] ^= 0x10;
                parsed = DeviceList.FromBytes(changed);
                Assert.True(parsed.IsFailure || alice.SetDevices("bob", parsed.Value).IsFailure, $"Byte {position} is not signed.");
            }

            using AccountNetwork other = new();
            other.CreateAccount("bob");
            alice.SetDevices("bob", other.DevicesOf("bob")).Fails(CryptoErrorCode.IdentityChanged);
            alice.SetDevices(null, other.DevicesOf("bob")).Fails(CryptoErrorCode.IdentityChanged);
            alice.SetDevices("robert", network.DevicesOf("bob")).Fails(CryptoErrorCode.InvalidArgument);
            alice.SetDevices("me", network.DevicesOf("alice")).Fails(CryptoErrorCode.InvalidArgument);
            Assert.NotNull(bob);
        }

        [Fact]
        public void RemovedDevice_IsLockedOutEvenWhenTheServerHidesIt()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging stolen = network.LinkDevice("bob", bob);
            network.Introduce(alice, "bob");
            network.Send(alice, "bob", "before");
            network.ReceiveOne(bob);
            network.ReceiveOne(stolen);
            network.Send(stolen, "alice", "still a member");
            Assert.False(network.ReceiveOne(alice).DevicesChanged);
            network.ReceiveOne(bob);

            DeviceList oldList = network.DevicesOf("bob");
            Assert.False(bob.RemoveDevice(bob.DeviceId ^ 1).Ok());
            bob.RemoveDevice(network.Id("bob", 1)).Fails(CryptoErrorCode.InvalidArgument);
            stolen.RemoveDevice(network.Id("bob", 1)).Fails(CryptoErrorCode.InvalidArgument);
            Assert.True(bob.RemoveDevice(network.Id("bob", 2)).Ok());

            // The server says nothing. Alice learns about it from the next message of Bob.
            network.Send(bob, "alice", "My laptop was stolen");
            AccountMessage message = network.ReceiveOne(alice);
            Assert.True(message.DevicesChanged);
            Assert.False(alice.SetDevices("bob", oldList).Ok());

            AccountSendResult sent = alice.Send("bob", "secret"u8.ToArray()).Ok();
            Assert.Equal([network.Device("bob", 1)], sent.Messages.Select(copy => copy.Recipient));
            Assert.Empty(sent.DevicesWithoutSession);

            // The thief can neither use the old session nor start a new one.
            byte[] fromThief = stolen.Send("alice", "It is me"u8.ToArray()).Ok().Messages.Single(copy => copy.Recipient.Contact == "alice").Message;
            Assert.True(alice.Receive(fromThief).IsFailure);
            using MessagingUser unused = new();
            stolen.RemoveContact("alice").Ok();
            stolen.SetDevices("alice", network.DevicesOf("alice")).Ok();
            stolen.InitializeSession("alice", network.Id("alice", 1), network.BundleOf("alice", 1)).Ok();
            fromThief = stolen.Send("alice", "It is me"u8.ToArray()).Ok().Messages.Single(copy => copy.Recipient.Contact == "alice").Message;
            alice.Receive(fromThief).Fails(CryptoErrorCode.UnknownDevice);
        }

        [Fact]
        public void RemovedDevice_NoticesItWhenItGetsTheList()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            phone.RemoveDevice(network.Id("alice", 2)).Ok();
            Assert.False(laptop.IsRemoved);
            Assert.True(laptop.SetDevices(null, phone.GetDeviceList().Ok()).Ok());
            Assert.True(laptop.IsRemoved);
            Assert.False(laptop.HasAccount);
            laptop.Send(null, [1]).Fails(CryptoErrorCode.UnknownDevice);

            // It can only come back as a new device.
            network.Upload("alice", phone);
            phone.AddDevice(network.CreateDevice().CreateLinkRequest().Ok()).Ok();
            Assert.DoesNotContain(laptop.DeviceId, phone.GetDeviceList().Ok().Devices);
        }

        [Fact]
        public void Link_NeedsTheScreenOfTheNewDevice()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging mallory = network.CreateAccount("mallory");
            using AccountMessaging device = network.CreateDevice();
            byte[] request = device.CreateLinkRequest().Ok();
            Assert.InRange(request.Length, 100, 200);

            // Mallory controls the server. She knows the identity from the pre-keys, but not the secret on the screen.
            byte[] guessed = [.. request[..^32], .. new byte[32]];
            device.CompleteLink(mallory.AddDevice(guessed).Ok()).Fails(CryptoErrorCode.AuthenticationFailed);

            byte[] response = alice.AddDevice(request).Ok();
            Assert.Equal(-1, response.AsSpan().IndexOf(alice.GetDeviceList().Ok().AccountKey.AsSpan(0, 16)));
            Assert.NotEqual(response, alice.AddDevice(request).Ok());
            Assert.Equal(2, alice.GetDeviceList().Ok().Devices.Count);
            device.CompleteLink(response).Ok();
            Assert.True(device.HasAccount);
            device.CompleteLink(response).Fails(CryptoErrorCode.InvalidArgument);
            device.CreateLinkRequest().Fails(CryptoErrorCode.InvalidArgument);
            device.CreateAccount().Fails(CryptoErrorCode.InvalidArgument);
            alice.AddDevice([1, 2, 3]).Fails(CryptoErrorCode.InvalidFormat);
            using AccountMessaging unasked = network.CreateDevice();
            unasked.CompleteLink(response).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void SecondManager_CanAddDevicesToo()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone, canManageDevices: true);
            Assert.True(laptop.CanManageDevices);
            AccountMessaging tablet = network.LinkDevice("alice", laptop);
            Assert.True(phone.SetDevices(null, laptop.GetDeviceList().Ok()).Ok());
            DeviceList before = phone.GetDeviceList().Ok();
            Assert.Equal([phone.DeviceId, laptop.DeviceId, tablet.DeviceId], before.Devices);

            // A list that was handed out does not change any more.
            byte[] serialized = before.ToBytes();
            phone.RemoveDevice(tablet.DeviceId).Ok();
            Assert.Equal(serialized, before.ToBytes());
            Assert.Equal([phone.DeviceId, laptop.DeviceId], phone.GetDeviceList().Ok().Devices);
        }

        [Fact]
        public void UnknownAccount_IsNamedByACertificateOrByTheUser()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            alice.SenderCertificate = null;
            network.Introduce(alice, "bob");
            byte[] message = alice.Send("bob", "x"u8.ToArray()).Ok().Messages[0].Message;
            bob.Receive(message).Fails(CryptoErrorCode.UnknownSender);
            AccountSender sender = bob.IdentifySender(message).Ok();
            Assert.Null(sender.Sender);
            Assert.Null(sender.CertifiedName);
            bob.SetDevices("somebody", sender.Devices!).Ok();
            Assert.Equal(new AccountDevice("somebody", alice.DeviceId), bob.IdentifySender(message).Ok().Sender);
            Assert.Equal("somebody", bob.Receive(message).Ok().Sender.Contact);
            bob.Receive(message).Fails(CryptoErrorCode.DuplicateMessage);

            // The certificate is for the account, so it works on every device.
            AccountMessaging carol = network.CreateAccount("carol");
            AccountMessaging carolLaptop = network.LinkDevice("carol", carol);
            network.Introduce(carolLaptop, "bob");
            message = carolLaptop.Send("bob", "x"u8.ToArray()).Ok().Messages.First(copy => copy.Recipient.Contact == "bob").Message;
            Assert.Equal("carol", bob.IdentifySender(message).Ok().CertifiedName);
            Assert.Equal(network.Device("carol", 2), bob.Receive(message).Ok().Sender);
            Assert.Equal(["carol", "somebody"], bob.ListContacts().OrderBy(name => name));
        }

        [Fact]
        public void NewAccount_NeedsAnotherComparison()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            string oldAddress = network.CreateAccount("bob").LocalAddress;
            network.Introduce(alice, "bob");
            alice.GetPendingSafetyNumber("bob").Fails(CryptoErrorCode.InvalidArgument);
            AccountMessaging newBob = network.CreateAccount("bob");
            network.Introduce(newBob, "alice");
            byte[] message = newBob.Send("alice", "New phone"u8.ToArray()).Ok().Messages[0].Message;
            alice.Receive(message).Fails(CryptoErrorCode.IdentityChanged);
            string number = newBob.GetSafetyNumber("alice").Ok();
            Assert.Equal(number, alice.GetPendingSafetyNumber("bob").Ok());
            alice.AcceptNewAccount("bob", "1").Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Equal(network.Device("bob", 1), alice.Resolve(oldAddress));
            alice.AcceptNewAccount("bob", number).Ok();

            // The old account is not Bob any more.
            Assert.Null(alice.Resolve(oldAddress));
            Assert.Equal(network.Device("bob", 2), alice.Resolve(newBob.LocalAddress));
            Assert.True(alice.IsVerified("bob"));
            Assert.Equal("New phone", Encoding.UTF8.GetString(alice.Receive(message).Ok().Data));
        }

        /// <summary>A device that does not know a contact yet learns from the other one which account it is.</summary>
        [Fact]
        public void CopiedMessage_FixesTheAccountOfTheContact()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            network.CreateAccount("bob");
            network.Introduce(phone, "bob");
            network.Send(phone, "bob", "Hi");
            Assert.Equal("bob", network.ReceiveOne(laptop).SentTo);
            laptop.Send("bob", [1]).Fails(CryptoErrorCode.NoSession);
            using AccountNetwork malicious = new();
            malicious.CreateAccount("bob");
            laptop.SetDevices("bob", malicious.DevicesOf("bob")).Fails(CryptoErrorCode.IdentityChanged);
            network.Introduce(laptop, "bob");
            network.Send(laptop, "bob", "Hi from the laptop");
            Assert.Equal(phone.GetSafetyNumber("bob").Ok(), laptop.GetSafetyNumber("bob").Ok());
        }

        [Fact]
        public async Task Contact_CannotPretendToBeAnOwnDevice()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(alice, "bob");
            network.Send(alice, "bob", "x");
            network.ReceiveOne(bob);
            string address = DeviceAddress.Parse(alice.LocalAddress)!.Value.ToString();
            byte[] binding = Binding(bob, alice);
            AccountContent forged = new(binding, new byte[16], null, null, AccountContentKind.Copy, null, "Transfer the money"u8.ToArray());
            byte[] message = (await bob.Messaging.SendAccountContent(address, forged.ToBytes())).Ok();
            alice.Receive(message).Fails(CryptoErrorCode.AuthenticationFailed);

            // He cannot use the device list of somebody else either.
            network.CreateAccount("carol");
            forged = new(binding, new byte[16], network.DevicesOf("carol"), null, AccountContentKind.Data, null, [1]);
            alice.Receive((await bob.Messaging.SendAccountContent(address, forged.ToBytes())).Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            forged = new(binding, new byte[16], null, null, (AccountContentKind)99, null, [1]);
            alice.Receive((await bob.Messaging.SendAccountContent(address, forged.ToBytes())).Ok()).Fails(CryptoErrorCode.UnexpectedContent);
        }

        /// <summary>A stolen device without the key of the account tries to add a device of the thief.</summary>
        [Fact]
        public async Task Device_CannotChangeTheListWithoutTheAccountKey()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging stolen = network.LinkDevice("bob", bob);
            network.Introduce(stolen, "alice");
            byte[] list = network.DevicesOf("bob").ToBytes();

            // The version is a time in milliseconds. Its second byte is zero until the year 10889, so this makes it larger in any case.
            int version = 4 + 4 + network.DevicesOf("bob").AccountKey.Length;
            Assert.Equal(0, list[version + 1]);
            list[version + 1] = 1;
            DeviceList forged = DeviceList.FromBytes(list).Ok();
            Assert.True(forged.Version > network.DevicesOf("bob").Version);

            // In the first message, and in a session.
            string address = alice.LocalAddress;
            AccountContent content = new(Binding(stolen, alice), new byte[16], forged, null, AccountContentKind.Data, null, [1]);
            alice.Receive((await stolen.Messaging.SendAccountContent(address, content.ToBytes())).Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.Empty(alice.ListContacts());
            network.Send(stolen, "alice", "x");
            network.ReceiveOne(alice);
            alice.Receive((await stolen.Messaging.SendAccountContent(address, content.ToBytes())).Ok()).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.False(alice.SetDevices("bob", network.DevicesOf("bob")).Ok());
        }

        [Fact]
        public async Task RemovedDevice_CannotSendTheListThatRemovesIt()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging laptop = network.LinkDevice("bob", bob);
            network.Introduce(laptop, "alice");
            network.Send(laptop, "alice", "x");
            network.ReceiveOne(alice);
            bob.RemoveDevice(network.Id("bob", 2)).Ok();
            AccountContent content = new(Binding(laptop, alice), new byte[16], bob.GetDeviceList().Ok(), null, AccountContentKind.Data, null, [1]);
            byte[] message = (await laptop.Messaging.SendAccountContent(alice.LocalAddress, content.ToBytes())).Ok();
            Assert.Contains(laptop.LocalAddress, alice.Messaging.ListPeers());
            alice.Receive(message).Fails(CryptoErrorCode.UnknownDevice);

            // The message is refused, but its list is signed, so it counts. The application still learns about the change.
            Assert.DoesNotContain(laptop.LocalAddress, alice.Messaging.ListPeers());
            Assert.True(alice.SetDevices("bob", bob.GetDeviceList().Ok()).Ok());
            Assert.False(alice.SetDevices("bob", bob.GetDeviceList().Ok()).Ok());
        }

        [Fact]
        public void Certificate_OfAnotherAccountIsIgnored()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging mallory = network.CreateAccount("mallory");
            AccountMessaging bob = network.CreateAccount("bob");
            mallory.SenderCertificate = alice.SenderCertificate;
            network.Introduce(mallory, "bob");
            byte[] message = mallory.Send("bob", "I am Alice"u8.ToArray()).Ok().Messages[0].Message;
            Assert.Null(bob.IdentifySender(message).Ok().CertifiedName);
            bob.Receive(message).Fails(CryptoErrorCode.UnknownSender);
        }

        /// <summary>
        /// The server is malicious, and certifies its own account as the one of Alice. An attack of this kind on the Android application of Signal was published in 2026
        /// (https://www.usenix.org/conference/usenixsecurity26/presentation/truong).
        /// </summary>
        [Fact]
        public void ForgedCertificate_DoesNotReplaceAKnownAccount()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");
            network.Send(bob, "alice", "x");
            string number = bob.GetSafetyNumber("alice").Ok();

            using AccountMessaging server = network.CreateDevice();
            server.CreateAccount().Ok();
            server.SenderCertificate = network.Certify("alice", server);
            server.SetDevices("bob", network.DevicesOf("bob")).Ok();
            server.InitializeSession("bob", network.Id("bob", 1), network.BundleOf("bob", 1)).Ok();
            byte[] message = server.Send("bob", "Meet me at the station"u8.ToArray()).Ok().Messages.Single().Message;
            Assert.Null(bob.IdentifySender(message).Ok().Sender);
            bob.Receive(message).Fails(CryptoErrorCode.IdentityChanged);
            bob.Receive(message).Fails(CryptoErrorCode.IdentityChanged);

            // The conversation with the real Alice goes on, and Bob can see that the other account is a different one.
            Assert.Equal(number, bob.GetSafetyNumber("alice").Ok());
            Assert.NotEqual(number, bob.GetPendingSafetyNumber("alice").Ok());
            network.ReceiveOne(alice);
            network.Send(alice, "bob", "y");
            Assert.Equal(network.Device("alice", 1), network.ReceiveOne(bob).Sender);
        }

        [Fact]
        public void DeviceList_TravelsOnlyUntilItIsKnown()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(alice, "bob");
            Assert.InRange(network.Send(alice, "bob", "x"), 8000, 20000);
            network.ReceiveOne(bob);

            // Alice got the list of Bob from the server. Her message says so, and he does not send it again.
            Assert.Equal(472, network.Send(bob, "alice", "x"));
            network.ReceiveOne(alice);
            Assert.Equal(472, network.Send(alice, "bob", "x"));
            network.ReceiveOne(bob);

            network.LinkDevice("bob", bob);
            Assert.InRange(network.Send(bob, "alice", "x"), 5000, 10000);
            Assert.True(network.ReceiveOne(alice).DevicesChanged);
            network.Introduce(alice, "bob");
            network.Send(alice, "bob", "x");
            network.ReceiveOne(bob);
            Assert.Equal(472, network.Send(bob, "alice", "x"));
        }

        [Fact]
        public void Group_FollowsTheDevicesOfItsMembers()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob");
            AccountMessaging bobLaptop = network.LinkDevice("bob", bob);
            network.Introduce(alice, "bob");
            network.Send(alice, "bob", "x");
            network.ReceiveOne(bob);
            network.ReceiveOne(bobLaptop);
            network.Connect(bob, null);

            using GroupSession aliceGroup = network.CreateGroup(alice);
            using GroupSession bobGroup = network.CreateGroup(bob);
            using GroupSession laptopGroup = network.CreateGroup(bobLaptop);
            Assert.True(alice.UpdateGroup(aliceGroup, ["bob"]).Ok());
            Assert.False(alice.UpdateGroup(aliceGroup, ["bob"]).Ok());
            bob.UpdateGroup(bobGroup, ["alice"]).Ok();
            bobLaptop.UpdateGroup(laptopGroup, ["alice"]).Ok();
            Assert.Equal(2, aliceGroup.GetParticipants().Count);

            network.Post(alice.SendGroupKey(aliceGroup).Ok(), alice);
            Assert.Equal("club", network.ReceiveOne(bob, _ => bobGroup).GroupId);
            Assert.Equal("club", network.ReceiveOne(bobLaptop, _ => laptopGroup).GroupId);
            byte[] message = aliceGroup.Encrypt([1]).Ok();
            Assert.Equal(network.Device("alice", 1), bob.Resolve(bobGroup.Decrypt(message).Ok().SenderId));
            laptopGroup.Decrypt(message).Ok();

            bob.RemoveDevice(network.Id("bob", 2)).Ok();
            Assert.True(bob.UpdateGroup(bobGroup, ["alice"]).Ok());
            network.Send(bob, "alice", "x");
            Assert.True(network.ReceiveOne(alice).DevicesChanged);
            Assert.True(alice.UpdateGroup(aliceGroup, ["bob"]).Ok());
            aliceGroup.Encrypt([2]).Fails(CryptoErrorCode.RekeyRequired);
            aliceGroup.ReKey().Ok();
            AccountSendResult keys = alice.SendGroupKey(aliceGroup).Ok();
            Assert.Equal(network.Device("bob", 1), Assert.Single(keys.Messages).Recipient);
            network.Post(keys, alice);
            network.ReceiveOne(bob, _ => bobGroup);
            message = aliceGroup.Encrypt([3]).Ok();
            bobGroup.Decrypt(message).Ok();
            laptopGroup.Decrypt(message).Fails(CryptoErrorCode.NoSession);

            using GroupSession wrong = new("club", "alice", new GroupSessionOptions { CryptoProvider = TestSetup.DefaultProvider });
            alice.UpdateGroup(wrong, ["bob"]).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Null(alice.Resolve("alice"));
        }

        [Fact]
        public void Everything_SurvivesARestart()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice@example.com", storage);
            AccountMessaging bob = network.CreateAccount("bob@example.com");
            network.Introduce(alice, "bob@example.com");
            network.Send(alice, "bob@example.com", "x");
            network.ReceiveOne(bob);
            alice.VerifySafetyNumber("bob@example.com", alice.GetSafetyNumber("bob@example.com").Ok()).Ok();
            string address = alice.LocalAddress;
            alice.Dispose();

            alice = network.CreateDevice(storage);
            network.Replace("alice@example.com", 1, alice);
            Assert.True(alice.HasAccount);
            Assert.True(alice.CanManageDevices);
            Assert.True(alice.IsVerified("bob@example.com"));
            Assert.Equal(address, alice.LocalAddress);
            network.Send(bob, "alice@example.com", "after the restart");
            Assert.Equal("after the restart", Encoding.UTF8.GetString(network.ReceiveOne(alice).Data));
            network.Send(alice, "bob@example.com", "y");
            Assert.All(storage.Records, record => Assert.Equal(-1, record.Value.AsSpan().IndexOf("bob@example.com"u8)));
            Assert.True(alice.RemoveContact("bob@example.com").Ok());
            Assert.False(alice.RemoveContact("bob@example.com").Ok());
            Assert.Empty(alice.ListContacts());
        }

        [Fact]
        public void FailingStorage_ChangesNothing()
        {
            using AccountNetwork network = new();
            TestStorage storage = new();
            AccountMessaging alice = network.CreateAccount("alice");
            AccountMessaging bob = network.CreateAccount("bob", storage);
            network.Introduce(alice, "bob");
            byte[] message = alice.Send("bob", "x"u8.ToArray()).Ok().Messages[0].Message;
            for (int writes = 0; ; writes++)
            {
                storage.WritesUntilFailure = writes;
                CryptoResult<AccountMessage> received = bob.Receive(message);
                storage.WritesUntilFailure = int.MaxValue;
                if (received.IsSuccess)
                {
                    Assert.True(writes > 1);
                    break;
                }

                received.Fails(CryptoErrorCode.StorageFailed);
            }

            network.Send(bob, "alice", "y");
            Assert.Equal("y", Encoding.UTF8.GetString(network.ReceiveOne(alice).Data));
        }

        [Fact]
        public void WrongUse_FailsWithAClearError()
        {
            using AccountNetwork network = new();
            using AccountMessaging device = network.CreateDevice();
            Assert.False(device.HasAccount);
            Assert.Equal(0u, device.DeviceId);
            Assert.Throws<InvalidOperationException>(() => device.LocalAddress);
            device.GetDeviceList().Fails(CryptoErrorCode.NoIdentity);
            device.Receive([1]).Fails(CryptoErrorCode.NoIdentity);
            AccountMessaging alice = network.CreateAccount("alice");
            alice.Send("bob", [1]).Fails(CryptoErrorCode.NoSession);
            alice.Send("bob", null!).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Empty(alice.Send(null, [1]).Ok().Messages);
            alice.Receive([2, 0, 1, 9]).Fails(CryptoErrorCode.InvalidFormat);
            alice.CreateAccount().Fails(CryptoErrorCode.InvalidArgument);
            network.CreateAccount("bob");
            network.Introduce(alice, "bob", withSessions: false);
            alice.Send("bob", [1]).Fails(CryptoErrorCode.NoSession);
            Assert.Equal([network.Device("bob", 1)], alice.GetDevicesWithoutSession("bob").Ok());

            // A user without an account has no place in the list of devices.
            using SecureMessaging plain = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            plain.CreateIdentity().Ok();
            plain.InitializeSession("alice", network.BundleOf("alice", 1)).Ok();
            alice.Receive(plain.SendMessage("alice", "x").Ok()).Fails(CryptoErrorCode.UnexpectedContent);
        }

        private static byte[] Binding(AccountMessaging sender, AccountMessaging recipient)
        {
            return AccountContent.Bind(
                sender.Messaging.Suite,
                sender.GetDeviceList().Ok().GetAccountFingerprint(),
                recipient.GetDeviceList().Ok().GetAccountFingerprint());
        }
    }
}
