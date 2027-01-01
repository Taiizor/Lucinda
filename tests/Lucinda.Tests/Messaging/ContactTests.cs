// <copyright file="ContactTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Providers;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>The rules for two lists of the same account, without any messages.</summary>
    public sealed class ContactTests : IDisposable
    {
        private readonly SuiteContext _suite = SuiteContext.Create(CipherSuite.ClassicalP384, TestSetup.DefaultProvider);
        private readonly AsymmetricKeyPair _key;

        public ContactTests()
        {
            _key = _suite.Signer.GenerateKeyPair();
        }

        public void Dispose()
        {
            _key.Dispose();
        }

        /// <summary>In whatever order three lists arrive, everybody gets the same devices.</summary>
        [Fact]
        public void Lists_LeadToTheSameDevicesInAnyOrder()
        {
            DeviceList[] lists = [Sign(100, 0, [1, 2, 3], []), Sign(200, 0, [1, 2, 3, 4], []), Sign(150, 0, [1, 2, 5], [3])];
            foreach (int[] order in (int[][])[[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]])
            {
                Contact contact = Contact.Create(_suite, "alice", lists[order[0]]).WithDevices(lists[order[1]]).WithDevices(lists[order[2]]);
                Assert.Equal([1, 2, 4], Numbers(contact.Devices));
                Assert.Equal([1, 2, 4, 5], Numbers(contact.CombinedDevices));
                Assert.Equal(lists[1].Id, contact.List!.Id);
                Assert.Equal(lists[2].Id, contact.Other!.Id);
                Assert.True(contact.NeedsSignature);
                Assert.True(contact.HasNewDevices);

                // The combined list ends this, also for those who get it from somebody else.
                DeviceList combined = Sign(300, 0, [1, 2, 4, 5], [3]);
                contact = Restore(contact).WithDevices(combined);
                Assert.Equal([1, 2, 4, 5], Numbers(contact.Devices));
                Assert.Null(contact.Other);
                Assert.False(contact.NeedsSignature);
                Assert.Same(contact, contact.WithDevices(combined));
                Assert.Same(contact, contact.WithDevices(lists[0]));
                Assert.Same(contact, contact.WithDevices(lists[2]));
            }
        }

        [Fact]
        public void OlderList_WithoutNewsChangesNothing()
        {
            Contact contact = Contact.Create(_suite, "alice", Sign(200, 0, [1, 2], [3]));
            Assert.False(contact.HasNewDevices);
            Assert.Same(contact, contact.WithDevices(Sign(100, 0, [1, 2, 3], [])));
            Assert.Same(contact, contact.WithDevices(null));

            // A change that nobody has reported yet stays marked.
            contact = (contact with { HasNewDevices = true }).WithDevices(Sign(150, 0, [1, 4], []));
            Assert.True(contact.HasNewDevices);
            Assert.NotNull(contact.Other);
        }

        /// <summary>A contact that is new here knows the removed devices from its first list.</summary>
        [Fact]
        public void RemovedDevice_IsKnownFromTheFirstList()
        {
            Contact contact = Contact.Create(_suite, "alice", Sign(100, 0, [1], [2])).WithDevices(Sign(200, 0, [1, 2, 3], []));
            Assert.Equal([1, 3], Numbers(contact.Devices));
            Assert.Equal([1, 3], Numbers(contact.CombinedDevices));
            Assert.True(contact.NeedsSignature);
            Assert.True(contact.WasRemoved(Entry(2).IdentityDigest));
            Assert.Null(contact.FindIdentity(Entry(2).DeviceId));
        }

        /// <summary>The account was restored from a backup. Devices that are only in lists from before are out, and it does not matter which list is the newest one now.</summary>
        [Theory]
        [InlineData(300)]
        [InlineData(500)]
        public void NewStart_RemovesEarlierDevices(long start)
        {
            Contact contact = Contact.Create(_suite, "alice", Sign(100, 0, [1, 2, 3], [])).WithDevices(Sign(200, 0, [1, 4], []));
            Assert.Equal([1, 2, 3, 4], Numbers(contact.CombinedDevices));
            contact = contact.WithDevices(Sign(start, start, [5, 4], [1]));
            Assert.Equal([4, 5], Numbers(contact.Devices));
            Assert.Equal([4, 5], Numbers(contact.CombinedDevices));
            Assert.All((int[])[1, 2, 3], device => Assert.True(contact.WasRemoved(Entry(device).IdentityDigest)));

            // Another device did not know it, and has signed a later list.
            contact = contact.WithDevices(Sign(600, 0, [1, 4, 6], []));
            Assert.Equal([4, 5, 6], Numbers(contact.CombinedDevices));
            Assert.False(contact.WasRemoved(Entry(5).IdentityDigest));
        }

        [Fact]
        public void SameVersion_MeansTheSameForEverybody()
        {
            DeviceList first = Sign(100, 0, [1, 2], []);
            DeviceList second = Sign(100, 0, [1, 3], []);
            Assert.NotEqual(first.IsNewerThan(second), second.IsNewerThan(first));
            Assert.False(first.IsNewerThan(first));
            Contact contact = Contact.Create(_suite, "alice", first).WithDevices(second);
            Contact other = Contact.Create(_suite, "alice", second).WithDevices(first);
            Assert.Equal(contact.List!.Id, other.List!.Id);
            Assert.Equal(Numbers(contact.CombinedDevices), Numbers(other.CombinedDevices));
        }

        [Fact]
        public void Knowledge_EndsWithTheDevice()
        {
            uint first = Entry(1).DeviceId;
            uint second = Entry(2).DeviceId;
            Contact contact = Contact.Create(_suite, "alice", Sign(100, 0, [1, 2], []));
            contact = contact.WithKnowledge(first, _ => new DeviceKnowledge([1], null, false)).WithKnowledge(second, _ => new DeviceKnowledge([2], [3], true));
            Assert.Same(contact, contact.WithKnowledge(second, known => known with { NeedsList = true }));
            contact = Restore(contact);
            Assert.Equal(new DeviceKnowledge([2], [3], true), contact.Knowledge[second]);
            Contact next = contact.WithDevices(Sign(200, 0, [1], [2]));
            Assert.Equal(new DeviceKnowledge([1], null, false), Assert.Single(next.Knowledge).Value);
            next = contact.WithDevices(Sign(200, 0, [1, 2, 3], []));
            Assert.Equal(contact.Knowledge.OrderBy(pair => pair.Key), next.Knowledge.OrderBy(pair => pair.Key));

            // When there are two lists, every device gets the second one, also those that have never written.
            next = contact.WithDevices(Sign(200, 0, [1, 3], [2])).WithDevices(Sign(150, 0, [1, 2, 4], []));
            Assert.Equal(new DeviceKnowledge([1], null, true), next.Knowledge[first]);
            Assert.Equal(new DeviceKnowledge(null, null, true), next.Knowledge[Entry(3).DeviceId]);
            Assert.Equal(2, next.Knowledge.Count);
        }

        [Fact]
        public void ListWithMistakes_IsNotRead()
        {
            byte[] list = Sign(100, 0, [1, 2], [3]).ToBytes();
            int devices = list.AsSpan().IndexOf(Entry(1).IdentityDigest);
            int removed = list.AsSpan().IndexOf(DeviceEntry.GetRemovedId(Entry(3).IdentityDigest));
            Assert.True(DeviceList.FromBytes(list).IsSuccess);

            // A device twice, and one that is removed
            byte[] changed = [.. list];
            Entry(1).IdentityDigest.CopyTo(changed, devices + 64);
            DeviceList.FromBytes(changed).Fails(CryptoErrorCode.InvalidFormat);
            changed = [.. list];
            DeviceEntry.GetRemovedId(Entry(1).IdentityDigest).CopyTo(changed, removed);
            DeviceList.FromBytes(changed).Fails(CryptoErrorCode.InvalidFormat);

            // More devices than an account can have
            byte[] many = [.. Enumerable.Range(10, 101).SelectMany(number => Entry(number).IdentityDigest)];
            changed = [.. list[..(devices - 2)], 0, 101, .. many, .. list[(devices + 128)..]];
            DeviceList.FromBytes(changed).Fails(CryptoErrorCode.InvalidFormat);
            Assert.Equal([1, 2], Numbers(DeviceList.FromBytes(list).Ok().Entries));
        }

        private static DeviceEntry Entry(int number)
        {
            return new DeviceEntry([.. Kdf.Hash([(byte)number])[..63], (byte)number]);
        }

        private static int[] Numbers(IEnumerable<DeviceEntry> entries)
        {
            return [.. entries.Select(entry => (int)entry.IdentityDigest[^1]).OrderBy(number => number)];
        }

        private Contact Restore(Contact contact)
        {
            return Contact.Deserialize(_suite, contact.Serialize(_suite));
        }

        private DeviceList Sign(long version, long start, int[] devices, int[] removed)
        {
            return DeviceList.Sign(_suite, _key, version, start, devices.Select(Entry), removed.Select(number => DeviceEntry.GetRemovedId(Entry(number).IdentityDigest)));
        }
    }
}
