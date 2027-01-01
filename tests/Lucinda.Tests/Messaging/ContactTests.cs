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
    /// <summary>The rules for several lists of the same account, without any messages.</summary>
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

        /// <summary>In whatever order the lists arrive, everybody gets the same devices, and knows the same lists.</summary>
        [Fact]
        public void Lists_LeadToTheSameDevicesInAnyOrder()
        {
            DeviceList[] lists = [Sign(100, 0, [1, 2, 3], []), Sign(200, 0, [1, 2, 3, 4], []), Sign(150, 0, [1, 2, 5], [3]), Sign(120, 0, [1, 2, 3, 6], [])];
            foreach (int[] order in (int[][])[[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2], [2, 0, 3, 1]])
            {
                Contact contact = Create(lists[order[0]]);
                foreach (int index in order[1..])
                {
                    contact = contact.WithDevices([lists[index]]);
                }

                Assert.Equal([1, 2, 4, 5, 6], Numbers(contact.Devices));
                Assert.Equal([lists[1].Id, lists[2].Id, lists[3].Id], contact.Account!.Lists.Select(list => list.Id));
                Assert.Equal(AccountDevices.Create(lists).Id, contact.Account.Id);
                Assert.True(contact.Account.CanBeCombined);
                Assert.True(contact.HasNewDevices);

                // The combined list replaces all of them, also for those who get it from somebody else.
                AccountDevices combined = contact.Account.Sign(_suite, _key, 300, contact.Devices);
                Assert.False(combined.CanBeCombined);
                contact = (Restore(contact) with { HasNewDevices = false }).WithDevices([combined.Newest]);
                Assert.Equal(combined.Id, contact.Account!.Id);
                Assert.Equal([1, 2, 4, 5, 6], Numbers(contact.Devices));
                Assert.False(contact.HasNewDevices);
                Assert.Same(contact, contact.WithDevices(lists));
            }
        }

        [Fact]
        public void OlderList_WithoutNewsChangesNothing()
        {
            Contact contact = Create(Sign(200, 0, [1, 2], [3]));
            Assert.False(contact.HasNewDevices);
            Assert.Same(contact, contact.WithDevices([Sign(100, 0, [1, 2, 3], [])]));
            Assert.Same(contact, contact.WithDevices(Array.Empty<DeviceList>()));

            // A change that nobody has reported yet stays marked, also when the next list changes nothing.
            contact = (contact with { HasNewDevices = true }).WithDevices([Sign(300, 0, [1, 2], [3])]);
            Assert.True(contact.HasNewDevices);
            Assert.Equal(300, contact.Account!.Newest.Version);
        }

        /// <summary>A removal counts in an older list as well, and for those who have only seen the newer one.</summary>
        [Fact]
        public void Removal_CountsInAnyList()
        {
            Contact contact = Create(Sign(100, 0, [1], [2])).WithDevices([Sign(200, 0, [1, 2, 3], [])]);
            Assert.Equal([1, 3], Numbers(contact.Devices));
            Assert.Null(contact.FindIdentity(Entry(2).DeviceId));
            Assert.Null(contact.FindDevice(Entry(2).IdentityDigest));
            Assert.True(contact.Account!.WasRemoved(Entry(2).IdentityDigest));
            DeviceList combined = contact.Account.Sign(_suite, _key, 0, contact.Devices).Newest;
            Assert.Equal(201, combined.Version);
            Assert.Equal([1, 3], Numbers(Create(combined).Devices));
            Assert.Single(combined.Removed);
        }

        /// <summary>
        /// The account was restored from a backup. Lists from before cannot add devices any more, also when their version is higher, because another device did not know it yet or has a wrong clock. They can
        /// still remove devices.
        /// </summary>
        [Fact]
        public void NewStart_EndsEarlierLists()
        {
            DeviceList[] lists = [Sign(100, 0, [1, 2, 3], []), Sign(600, 0, [1, 4, 6], []), Sign(300, 300, [5, 4, 2], [1]), Sign(700, 0, [1, 4, 7], [2])];
            foreach (int[] order in (int[][])[[0, 1, 2, 3], [3, 2, 1, 0], [2, 3, 0, 1], [1, 0, 3, 2]])
            {
                Contact contact = Create(lists[order[0]]).WithDevices([lists[order[1]], lists[order[2]]]).WithDevices([lists[order[3]]]);
                Assert.Equal([4, 5], Numbers(contact.Devices));
                Assert.Equal([lists[2].Id, lists[3].Id], contact.Account!.Lists.Select(list => list.Id));
                DeviceList combined = contact.Account.Sign(_suite, _key, 400, contact.Devices).Newest;
                Assert.Equal((300, 400), (combined.Start, combined.Version));
                Assert.Equal([4, 5], Numbers(Create(combined).WithDevices(lists).Devices));
                Assert.Single(contact.WithDevices([combined]).Account!.Lists);
            }

            Assert.True(lists[2].IsNewerThan(lists[3]));
            Assert.False(lists[3].IsNewerThan(lists[2]));
            Assert.True(lists[3].IsNewerThan(lists[1]));
            Assert.True(lists[0].IsNewerThan(null));
        }

        /// <summary>Repeated names must not use up the space of a list.</summary>
        [Fact]
        public void RemovedDevice_IsNamedOnce()
        {
            Contact contact = Create(Sign(100, 0, [1, 2], [29, 29])).WithDevices([Sign(200, 0, [1, 3], [28, 29])]);
            byte[][] expected = [.. new[] { 28, 29, 3 }.Select(i => DeviceEntry.GetRemovedId(Entry(i).IdentityDigest))];
            Assert.Equal(expected, contact.Account!.Sign(_suite, _key, 300, [Entry(1), Entry(2)]).Newest.Removed);
            Assert.Equal(expected[1..2], Create(Sign(100, 0, [1, 2], [29, 29])).Account!.Sign(_suite, _key, 300, [Entry(1), Entry(2)]).Newest.Removed);
        }

        /// <summary>A list can only name 256 removed devices. Then the account starts again, so that the first ones cannot come back.</summary>
        [Fact]
        public void ManyRemovals_LeadToANewStart()
        {
            int[] gone = [.. Enumerable.Range(10, 256)];
            DeviceList before = Sign(100, 0, [1, 2, 3, 4], gone);
            DeviceList parallel = Sign(150, 0, [1, 2, 3, 4, 5], gone);
            Contact contact = Create(before);
            AccountDevices after = contact.Account!.Sign(_suite, _key, 200, [Entry(1), Entry(2), Entry(3)]);
            Assert.Single(after.Lists);
            Assert.Equal((200, 200), (after.Newest.Start, after.Newest.Version));

            // The last ones are still named, for the case that somebody else starts again as well.
            Assert.Equal(
                [.. Enumerable.Range(139, 127).Append(4).Select(i => DeviceEntry.GetRemovedId(Entry(i).IdentityDigest))],
                after.Newest.Removed);
            contact = contact.WithDevices(after);
            Assert.Equal([1, 2, 3], Numbers(contact.Devices));
            Assert.Same(contact, contact.WithDevices([before, parallel, Sign(50, 0, [1, 2, 3, 4, 10], [])]));

            // Two managers do that at the same time, and agree at once.
            AccountDevices other = Create(before).Account!.Sign(_suite, _key, 210, [Entry(1), Entry(2), Entry(4)]);
            Assert.Equal(contact.WithDevices(other.Lists).Account!.Id, Create(other.Newest).WithDevices(after.Lists).Account!.Id);
            Assert.Equal([1, 2], Numbers(contact.WithDevices(other.Lists).Devices));
        }

        [Fact]
        public void SameVersion_MeansTheSameForEverybody()
        {
            DeviceList first = Sign(100, 0, [1, 2], []);
            DeviceList second = Sign(100, 0, [1, 3], []);
            Assert.NotEqual(first.IsNewerThan(second), second.IsNewerThan(first));
            Assert.False(first.IsNewerThan(first));
            Assert.Equal(Create(first).WithDevices([second]).Account!.Id, Create(second).WithDevices([first]).Account!.Id);
        }

        /// <summary>A contact can sign any number of lists. Only some are kept, and everything has the same result after a restart.</summary>
        [Fact]
        public void NumberOfLists_IsLimited()
        {
            DeviceList[] lists = [.. Enumerable.Range(0, 20).Select(i => Sign(100 + i, 0, [1, 10 + i], i == 0 ? [29] : []))];
            Contact contact = Create(lists[0]).WithDevices(lists[1..]);
            Assert.Equal(AccountDevices.MaxLists, contact.Account!.Lists.Count);
            Assert.Equal(Numbers(contact.Devices), Numbers(Restore(contact).Devices));
            Assert.Same(contact, contact.WithDevices(lists));

        }

        /// <summary>Two lists can have more devices than one. Nobody combines them then, and only the first ones count for everybody, until one is removed.</summary>
        [Fact]
        public void NumberOfDevices_IsLimited()
        {
            DeviceList first = Sign(100, 0, [.. Enumerable.Range(1, 100)], []);
            DeviceList second = Sign(200, 0, [1, 101, 102], []);
            Contact contact = Create(first).WithDevices([second]);
            Assert.Equal([.. Enumerable.Range(1, 98), 101, 102], Numbers(contact.Devices));
            Assert.Equal(contact.Account!.Id, Create(second).WithDevices([first]).Account!.Id);
            Assert.Equal(DeviceList.MaxDevices, Restore(contact).Devices.Count);
            Assert.False(contact.Account.CanBeCombined);

            // Two places become free, and nobody has forgotten who waits for them.
            AccountDevices next = contact.Account.Sign(_suite, _key, 300, [.. contact.Devices.Except([Entry(50)])]);
            Assert.Equal([.. Enumerable.Range(1, 99).Except([50]), 101, 102], Numbers(next.Entries));
            Assert.False(next.CanBeCombined);
            next = next.Sign(_suite, _key, 400, [.. next.Entries.Except([Entry(51)])]);
            Assert.Equal([.. Enumerable.Range(1, 100).Except([50, 51]), 101, 102], Numbers(next.Entries));
            Assert.True(next.CanBeCombined);
        }

        [Fact]
        public void Knowledge_EndsWithTheDevice()
        {
            uint first = Entry(1).DeviceId;
            uint second = Entry(2).DeviceId;
            DeviceKnowledge knowledge = new(new byte[16], true);
            Contact contact = Create(Sign(100, 0, [1, 2], [])).WithKnowledge(first, knowledge).WithKnowledge(second, knowledge with { NeedsLists = false });
            Assert.Same(contact, contact.WithKnowledge(first, new DeviceKnowledge(new byte[16], true)));
            contact = Restore(contact);
            Assert.Equal(knowledge, contact.Knowledge[first]);
            Assert.Equal(first, Assert.Single(contact.WithDevices([Sign(200, 0, [1], [2])]).Knowledge).Key);
            Assert.Equal(2, contact.WithDevices([Sign(200, 0, [1, 2, 3], [])]).Knowledge.Count);
        }

        [Fact]
        public void ListWithMistakes_IsNotRead()
        {
            byte[] list = Sign(100, 0, [1, 2], [3]).ToBytes();
            int devices = list.AsSpan().IndexOf(Entry(1).IdentityDigest);
            int removed = list.AsSpan().IndexOf(DeviceEntry.GetRemovedId(Entry(3).IdentityDigest));
            Assert.Equal([1, 2], Numbers(DeviceList.FromBytes(list).Ok().Entries));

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

            // Lists of two accounts
            using AsymmetricKeyPair other = _suite.Signer.GenerateKeyPair();
            using WireWriter writer = new();
            AccountDevices.WriteLists(writer, [Sign(100, 0, [1], []), DeviceList.Sign(_suite, other, 200, 0, [Entry(1)], [])]);
            Assert.Throws<ProtocolException>(() => AccountDevices.ReadLists(new WireReader(writer.ToArray())));

            // More lists than anybody keeps
            using WireWriter tooMany = new();
            AccountDevices.WriteLists(tooMany, [.. Enumerable.Range(0, 9).Select(_ => DeviceList.FromBytes(list).Ok())]);
            Assert.Throws<ProtocolException>(() => AccountDevices.ReadLists(new WireReader(tooMany.ToArray())));
        }

        /// <summary>
        /// Random managers and contacts get any earlier list in any order, have wrong clocks, add and remove devices, and restore old backups. When everybody has heard of everything, they agree, no
        /// removed device is back, nobody signs any more, and without backups no honest device is lost.
        /// </summary>
        [Theory]
        [InlineData(1, false, false)]
        [InlineData(2, false, true)]
        [InlineData(3, true, false)]
        [InlineData(4, true, true)]
        public void RandomChanges_LeadToTheSameDevices(int seed, bool restores, bool hearsOnlyFromOthers)
        {
            for (int i = 0; i < 20; i++)
            {
                Model model = new(this, new Random((seed * 1000) + i), restores);
                model.Run(hearsOnlyFromOthers, $"Seed {seed}, run {i}: ");
            }
        }

        private static DeviceEntry Entry(int number)
        {
            byte[] identity = [.. Kdf.Hash(BitConverter.GetBytes(number))[..60], .. BitConverter.GetBytes(number)];
            return new DeviceEntry(identity);
        }

        private static int Number(DeviceEntry entry)
        {
            return BitConverter.ToInt32(entry.IdentityDigest, 60);
        }

        private static int[] Numbers(IEnumerable<DeviceEntry> entries)
        {
            return [.. entries.Select(Number).OrderBy(number => number)];
        }

        private Contact Create(DeviceList list)
        {
            return Contact.Create(_suite, "alice", [list]);
        }

        private Contact Restore(Contact contact)
        {
            return Contact.Deserialize(_suite, contact.Serialize(_suite));
        }

        private DeviceList Sign(long version, long start, int[] devices, int[] removed)
        {
            return DeviceList.Sign(_suite, _key, version, start, devices.Select(Entry), removed.Select(number => DeviceEntry.GetRemovedId(Entry(number).IdentityDigest)));
        }

        /// <param name="Number">The device, or 0 for a contact.</param>
        /// <param name="ClockDifference">How wrong the clock is.</param>
        private sealed record Actor(int Number, bool IsManager, long ClockDifference)
        {
            public AccountDevices Known { get; set; } = null!;
        }

        private sealed class Model(ContactTests test, Random random, bool restores)
        {
            private readonly List<DeviceList> _all = [test.Sign(1000, 1000, [1], [])];
            private readonly List<Actor> _actors = [];
            private readonly HashSet<int> _removed = [];
            private long _now = 1000;
            private int _next = 2;

            public void Run(bool hearsOnlyFromOthers, string name)
            {
                _actors.Add(new Actor(1, true, 0) { Known = AccountDevices.Create(_all) });
                _actors.AddRange(Enumerable.Range(0, 3).Select(_ => new Actor(0, false, 0) { Known = AccountDevices.Create(_all) }));
                for (int step = 0; step < 50; step++)
                {
                    _now += random.Next(3);
                    Actor actor = _actors[random.Next(_actors.Count)];
                    int action = actor.IsManager && !_removed.Contains(actor.Number) && Contains(actor) ? random.Next(10) : 0;
                    switch (action)
                    {
                        case < 5:
                            Hear(actor, _all[random.Next(_all.Count)]);
                            break;
                        case < 8:
                            int added = _next++;
                            Sign(actor, [.. actor.Known.Entries, Entry(added)]);
                            _actors.Add(new Actor(added, random.Next(2) == 0, random.Next(-20, 20)) { Known = actor.Known });
                            break;
                        case 8 when restores:
                            // The backup and the list of the server are old, and the user keeps some devices.
                            AccountDevices old = AccountDevices.Create([_all[random.Next(_all.Count)], _all[random.Next(_all.Count)]]);
                            int restored = _next++;
                            Actor phone = new(restored, true, random.Next(-20, 20)) { Known = old };
                            Sign(phone, [.. old.Entries.Where(_ => random.Next(3) > 0), Entry(restored)], startsAgain: true);
                            _actors.Add(phone);
                            break;
                        default:
                            DeviceEntry gone = actor.Known.Entries[random.Next(actor.Known.Entries.Count)];
                            if (Number(gone) != actor.Number)
                            {
                                _removed.Add(Number(gone));
                                Sign(actor, [.. actor.Known.Entries.Where(entry => entry != gone)]);
                            }

                            break;
                    }
                }

                int signed = 0;
                for (int round = 0; round < 4; round++)
                {
                    signed = _all.Count;
                    foreach (Actor actor in _actors)
                    {
                        DeviceList[] lists = hearsOnlyFromOthers ? [.. _actors.SelectMany(other => other.Known.Lists)] : [.. _all];
                        foreach (DeviceList list in lists.Distinct().OrderBy(_ => random.Next()))
                        {
                            Hear(actor, list);
                        }
                    }
                }

                Assert.True(signed == _all.Count, name + "The managers do not stop signing.");
                int[] devices = Numbers(_actors[0].Known.Entries);
                Assert.All(_actors, actor => Assert.Equal(devices, Numbers(actor.Known.Entries)));
                Assert.True(!devices.Intersect(_removed).Any(), $"{name}{string.Join(", ", devices)} contain one of {string.Join(", ", _removed)}.");
                Assert.True(restores || devices.Length == _next - 1 - _removed.Count, $"{name}Only {string.Join(", ", devices)} without {string.Join(", ", _removed)}.");
            }

            private static bool Contains(Actor actor)
            {
                return actor.Known.FindDevice(Entry(actor.Number).IdentityDigest) != null;
            }

            private void Hear(Actor actor, DeviceList list)
            {
                actor.Known = actor.Known.Add([list]);
                if (actor.IsManager && !_removed.Contains(actor.Number) && Contains(actor) && actor.Known.CanBeCombined)
                {
                    Sign(actor, actor.Known.Entries);
                }
            }

            private void Sign(Actor actor, IReadOnlyCollection<DeviceEntry> devices, bool startsAgain = false)
            {
                actor.Known = actor.Known.Sign(test._suite, test._key, _now + actor.ClockDifference, devices, startsAgain);
                _all.Add(actor.Known.Newest);
            }
        }
    }
}
