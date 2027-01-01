// <copyright file="BackupTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>Backups of accounts, and a server that may be malicious when one is restored.</summary>
    public class BackupTests
    {
        private static readonly byte[] Groups = Encoding.UTF8.GetBytes("book club: alice, bob@example.com");

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void LostPhone_IsReplaced(CipherSuite suite, string provider)
        {
            using AccountNetwork network = new(suite, provider);
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob@example.com");
            network.Introduce(phone, "bob@example.com");
            network.Send(phone, "bob@example.com", "from the phone");
            network.ReceiveOne(bob);
            network.ReceiveOne(laptop);
            string number = bob.GetSafetyNumber("alice").Ok();
            phone.VerifySafetyNumber("bob@example.com", number).Ok();

            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key, Groups).Ok();
            Assert.Equal(-1, backup.AsSpan().IndexOf("bob@example.com"u8));
            Assert.Equal(-1, backup.AsSpan().IndexOf("book club"u8));

            // The user types the key into the new phone, and confirms that the laptop is still there.
            AccountMessaging newPhone = network.CreateDevice();
            using RecoveryKey typed = RecoveryKey.Parse(key.ToText().ToLowerInvariant().Replace('-', ' ')).Ok();
            RestoredBackup restored = newPhone.RestoreBackup(backup, typed, network.DevicesOf("alice"), [2]).Ok();
            Assert.Equal(Groups, restored.ApplicationData);
            Assert.InRange(restored.CreatedAt, DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
            network.Upload("alice", newPhone);
            Assert.InRange(newPhone.DeviceId, 3u, uint.MaxValue);
            Assert.True(newPhone.CanManageDevices);
            Assert.Equal([2u, newPhone.DeviceId], newPhone.GetDeviceList().Ok().Devices);
            Assert.True(newPhone.IsVerified("bob@example.com"));
            Assert.Equal(number, newPhone.GetSafetyNumber("bob@example.com").Ok());

            // Bob learns about the new phone from its first message, and the number that he has compared is still valid.
            network.Send(newPhone, "bob@example.com", "from the new phone");
            AccountMessage message = network.ReceiveOne(bob);
            Assert.Equal(new AccountDevice("alice", newPhone.DeviceId), message.Sender);
            Assert.True(message.DevicesChanged);
            Assert.Equal(number, bob.GetSafetyNumber("alice").Ok());
            Assert.Equal("from the new phone", Encoding.UTF8.GetString(network.ReceiveOne(laptop).Data));
            network.Send(bob, "alice", "Hi");
            Assert.Equal("Hi", Encoding.UTF8.GetString(network.ReceiveOne(newPhone).Data));
            Assert.Equal("Hi", Encoding.UTF8.GetString(network.ReceiveOne(laptop).Data));

            // Whoever has found the old phone is locked out.
            byte[] fromThief = phone.Send("bob@example.com", [1]).Ok().Messages.Single(copy => copy.Recipient.Contact != null).Message;
            Assert.True(bob.Receive(fromThief).IsFailure);
            Assert.DoesNotContain(bob.Send("alice", [1]).Ok().Messages, copy => copy.Recipient.DeviceId == 1);
        }

        /// <summary>The server gives the list from before the laptop was stolen, or none at all.</summary>
        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void OldList_DoesNotBringBackAStolenDevice(bool serverHasAList)
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging stolen = network.LinkDevice("alice", phone);
            AccountMessaging bob = network.CreateAccount("bob");
            network.Introduce(bob, "alice");
            network.Send(bob, "alice", "x");
            network.ReceiveOne(stolen);
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            DeviceList oldList = network.DevicesOf("alice");
            phone.RemoveDevice(2).Ok();
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            Assert.Equal(3u, tablet.DeviceId);
            network.Introduce(bob, "alice");

            AccountMessaging newPhone = network.CreateDevice();
            newPhone.RestoreBackup(backup, key, serverHasAList ? oldList : null).Ok();
            Assert.Equal([newPhone.DeviceId], newPhone.GetDeviceList().Ok().Devices);

            // The old list does not know that the tablet had the number 3. The new phone gets another one, so nobody mistakes one for the other.
            Assert.NotEqual(tablet.DeviceId, newPhone.DeviceId);
            Assert.True(bob.Messaging.HasSession(tablet.LocalAddress));
            network.Upload("alice", newPhone);
            Assert.True(bob.SetDevices("alice", newPhone.GetDeviceList().Ok()).Ok());
            Assert.False(bob.Messaging.HasSession(tablet.LocalAddress));
            network.Send(bob, "alice", "only for the new phone");
            byte[] message = network.TakeMessage("alice", newPhone.DeviceId);
            Assert.True(tablet.Receive(message).IsFailure);
            Assert.True(stolen.Receive(message).IsFailure);
            Assert.Equal("only for the new phone", Encoding.UTF8.GetString(newPhone.Receive(message).Ok().Data));
        }

        /// <summary>The tablet was added after the backup.</summary>
        [Fact]
        public void NewerListOfTheServer_IsUsedWhenItIsAuthentic()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(key).Ok();
            AccountMessaging tablet = network.LinkDevice("alice", phone);
            DeviceList latest = network.DevicesOf("alice");

            // The server raises the version. Without the key of the account it cannot sign that.
            byte[] changed = latest.ToBytes();
            changed[4 + 4 + latest.AccountKey.Length + 1] = 1;
            DeviceList forged = DeviceList.FromBytes(changed).Ok();
            Assert.True(forged.Version > latest.Version);
            using AccountMessaging newPhone = network.CreateDevice();
            newPhone.RestoreBackup(backup, key, forged, [2]).Fails(CryptoErrorCode.AuthenticationFailed);
            Assert.False(newPhone.HasAccount);

            newPhone.RestoreBackup(backup, key, latest, [2]).Ok();
            Assert.Equal([2u, newPhone.DeviceId], newPhone.GetDeviceList().Ok().Devices);
            Assert.True(newPhone.GetDeviceList().Ok().Version > latest.Version);
            Assert.True(tablet.SetDevices(null, newPhone.GetDeviceList().Ok()).Ok());
            Assert.True(tablet.HasAccount);
        }

        [Fact]
        public void WrongKeyAndDamagedBackup_ChangeNothing()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            using RecoveryKey key = RecoveryKey.Generate();
            using RecoveryKey wrong = RecoveryKey.Generate();
            byte[] backup = alice.CreateBackup(key, Groups).Ok();
            using AccountMessaging device = network.CreateDevice();
            device.RestoreBackup(backup, wrong, null).Fails(CryptoErrorCode.AuthenticationFailed);
            device.RestoreBackup(backup, "password", null).Fails(CryptoErrorCode.InvalidArgument);
            device.RestoreBackup(backup, (RecoveryKey)null!, null).Fails(CryptoErrorCode.InvalidArgument);
            device.RestoreBackup(null!, key, null).Fails(CryptoErrorCode.InvalidArgument);
            device.RestoreBackup(network.DevicesOf("alice").ToBytes(), key, null).Fails(CryptoErrorCode.InvalidFormat);
            for (int position = 0; position < backup.Length; position += position < 8 ? 1 : 997)
            {
                byte[] changed = [.. backup];
                changed[position] ^= 1;
                Assert.True(device.RestoreBackup(changed, key, null).IsFailure, $"Byte {position}");
            }

            Assert.True(device.RestoreBackup(backup[..^1], key, null).IsFailure);
            Assert.False(device.HasAccount);

            // The server mixes up two accounts.
            network.CreateAccount("carol");
            device.RestoreBackup(backup, key, network.DevicesOf("carol")).Fails(CryptoErrorCode.IdentityChanged);
            device.RestoreBackup(backup, key, null, [7]).Fails(CryptoErrorCode.UnknownDevice);
            Assert.False(device.HasAccount);
            Assert.Empty(device.ListContacts());
            device.RestoreBackup(backup, key, null, [1]).Ok();
            Assert.Equal([1u, device.DeviceId], device.GetDeviceList().Ok().Devices);
            device.RestoreBackup(backup, key, null).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public void OnlyADeviceWithTheAccountKey_CanCreateABackup()
        {
            using AccountNetwork network = new();
            AccountMessaging phone = network.CreateAccount("alice");
            AccountMessaging laptop = network.LinkDevice("alice", phone);
            using AccountMessaging unused = network.CreateDevice();
            using RecoveryKey key = RecoveryKey.Generate();
            laptop.CreateBackup(key).Fails(CryptoErrorCode.InvalidArgument);
            unused.CreateBackup(key).Fails(CryptoErrorCode.NoIdentity);
            phone.CreateBackup((RecoveryKey)null!).Fails(CryptoErrorCode.InvalidArgument);
            phone.CreateBackup(string.Empty).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public async Task Password_ProtectsABackupToo()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            byte[] backup = alice.CreateBackup("correct horse battery staple", Groups).Ok();
            using AccountMessaging device = network.CreateDevice();
            (await device.RestoreBackupAsync(backup, "wrong", null)).Fails(CryptoErrorCode.AuthenticationFailed);
            using RecoveryKey key = RecoveryKey.Generate();
            (await device.RestoreBackupAsync(backup, key, null)).Fails(CryptoErrorCode.InvalidArgument);

            // A manipulated number of iterations must not stop the application for hours, or make the password easy to guess.
            foreach (byte high in new byte[] { 0, 255 })
            {
                byte[] changed = [.. backup];
                int iterations = 3 + 1 + 1 + 4 + 32;
                Assert.Equal(600_000, (changed[iterations + 1] << 16) | (changed[iterations + 2] << 8) | changed[iterations + 3]);
                changed[iterations] = high;
                changed[iterations + 1] = 0;
                (await device.RestoreBackupAsync(changed, "correct horse battery staple", null)).Fails(CryptoErrorCode.InvalidFormat);
            }

            Assert.Equal(Groups, (await device.RestoreBackupAsync(backup, "correct horse battery staple", null)).Ok().ApplicationData);
            Assert.True(device.HasAccount);
        }

        [Fact]
        public void FailingStorage_AllowsAnotherAttempt()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            network.CreateAccount("bob");
            network.Introduce(alice, "bob", withSessions: false);
            using RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = alice.CreateBackup(key).Ok();
            TestStorage storage = new();
            using (AccountMessaging device = network.CreateDevice(storage))
            {
                for (int writes = 0; ; writes++)
                {
                    storage.WritesUntilFailure = writes;
                    CryptoResult<RestoredBackup> result = device.RestoreBackup(backup, key, null);
                    storage.WritesUntilFailure = int.MaxValue;
                    if (result.IsSuccess)
                    {
                        Assert.True(writes > 3);
                        break;
                    }

                    result.Fails(CryptoErrorCode.StorageFailed);
                    Assert.False(device.HasAccount);
                }
            }

            using AccountMessaging reopened = network.CreateDevice(storage);
            Assert.True(reopened.CanManageDevices);
            Assert.Equal(["bob"], reopened.ListContacts());
        }

        /// <summary>A wiped key consists of zeros. A backup with it could be opened by everybody, and not by the user.</summary>
        [Fact]
        public void RecoveryKey_IsNotUsedAfterItWasWiped()
        {
            using AccountNetwork network = new();
            AccountMessaging alice = network.CreateAccount("alice");
            RecoveryKey key = RecoveryKey.Generate();
            byte[] backup = alice.CreateBackup(key).Ok();
            key.Dispose();
            Assert.Throws<ObjectDisposedException>(() => alice.CreateBackup(key));
            Assert.Throws<ObjectDisposedException>(key.ToText);
            Assert.Throws<ObjectDisposedException>(key.ToBytes);
            using AccountMessaging device = network.CreateDevice();
            Assert.Throws<ObjectDisposedException>(() => device.RestoreBackup(backup, key, null));
        }

        [Fact]
        public void RecoveryKey_IsEasyToTypeAndNoticesErrors()
        {
            using RecoveryKey key = RecoveryKey.FromBytes([.. Enumerable.Range(0, 32).Select(i => (byte)(i * 7))]);
            string text = key.ToText();
            Assert.Equal(14, text.Split('-').Length);
            Assert.All(text.Split('-'), group => Assert.Equal(4, group.Length));
            Assert.Equal(key.ToBytes(), RecoveryKey.Parse(text).Ok().ToBytes());
            Assert.Equal(key.ToBytes(), RecoveryKey.Parse($"  {text.Replace("-", string.Empty).ToLowerInvariant().Replace('0', 'o').Replace('1', 'l')}\n").Ok().ToBytes());

            // Every wrong character and every exchange of two neighbors is noticed.
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] == '-')
                {
                    continue;
                }

                char other = text[i] == 'X' ? 'Y' : 'X';
                RecoveryKey.Parse(text[..i] + other + text[(i + 1)..]).Fails(CryptoErrorCode.InvalidFormat);
                if (i + 1 < text.Length && text[i + 1] != '-' && text[i] != text[i + 1])
                {
                    RecoveryKey.Parse(text[..i] + text[i + 1] + text[i] + text[(i + 2)..]).Fails(CryptoErrorCode.InvalidFormat);
                }
            }

            RecoveryKey.Parse(text[..^1]).Fails(CryptoErrorCode.InvalidFormat);
            RecoveryKey.Parse(text + "0").Fails(CryptoErrorCode.InvalidFormat);
            RecoveryKey.Parse(text[..^1] + "U").Fails(CryptoErrorCode.InvalidFormat);
            RecoveryKey.Parse(string.Empty).Fails(CryptoErrorCode.InvalidFormat);
            RecoveryKey.Parse(null!).Fails(CryptoErrorCode.InvalidArgument);
            Assert.Throws<ArgumentException>(() => RecoveryKey.FromBytes(new byte[16]));

            // The key does not get into a log by accident.
            Assert.DoesNotContain(text[..4], key.ToString());
            Assert.NotEqual(RecoveryKey.Generate().ToBytes(), RecoveryKey.Generate().ToBytes());
        }
    }
}
