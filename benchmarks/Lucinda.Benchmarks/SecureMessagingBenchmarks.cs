// <copyright file="SecureMessagingBenchmarks.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using BenchmarkDotNet.Attributes;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// Benchmarks for sessions and groups.
    /// </summary>
    [MemoryDiagnoser]
    public class SecureMessagingBenchmarks
    {
        private readonly byte[] _data = new byte[1024];
        private SecureMessaging _alice = null!;
        private SecureMessaging _bob = null!;
        private SecureMessaging _carol = null!;
        private PreKeyBundle _bundle = null!;
        private GroupSession _groupAlice = null!;
        private GroupSession _groupBob = null!;

        /// <summary>Gets or sets the measured setup.</summary>
        [ParamsSource(nameof(Setups))]
        public BenchmarkSetup Setup { get; set; } = null!;

        /// <summary>Gets the setups.</summary>
        public static IEnumerable<BenchmarkSetup> Setups => BenchmarkSetup.All;

        /// <summary>Creates users, a session and a group.</summary>
        [GlobalSetup]
        public void CreateUsers()
        {
            _alice = CreateUser();
            _bob = CreateUser();
            _carol = CreateUser();
            _bundle = _bob.CreatePreKeyPublication(0).Value.TakeBundle();
            _alice.InitializeSession("bob", _bob.CreatePreKeyBundle().Value);
            RoundTrip();

            GroupSessionOptions options = new() { Suite = Setup.Suite, CryptoProvider = Setup.Provider, MaxMessagesPerKey = int.MaxValue };
            _groupAlice = new GroupSession("group", "alice", options);
            _groupBob = new GroupSession("group", "bob", options);
            _groupAlice.Initialize();
            _groupBob.AddParticipant("alice");
            _groupBob.ProcessDistributionMessage("alice", _groupAlice.CreateDistributionMessage().Value);
        }

        /// <summary>Disposes the users and the group.</summary>
        [GlobalCleanup]
        public void Cleanup()
        {
            _alice.Dispose();
            _bob.Dispose();
            _carol.Dispose();
            _groupAlice.Dispose();
            _groupBob.Dispose();
        }

        /// <summary>Creates a signed one-time pre-key.</summary>
        [Benchmark(Description = "Create pre-key bundle")]
        public PreKeyBundle CreateBundle()
        {
            return _bob.CreatePreKeyBundle().Value;
        }

        /// <summary>Verifies a bundle and computes the PQXDH handshake.</summary>
        [Benchmark(Description = "Start session")]
        public bool StartSession()
        {
            return _carol.InitializeSession("bob", _bundle).Value;
        }

        /// <summary>One message in each direction, so both sides perform a ratchet step.</summary>
        [Benchmark(Description = "Round trip of 1 KB")]
        public byte[] RoundTrip()
        {
            _bob.ReceiveData("alice", _alice.SendMessage("bob", _data).Value);
            return _alice.ReceiveData("bob", _bob.SendMessage("alice", _data).Value).Value;
        }

        /// <summary>Messages in the same direction, without ratchet steps.</summary>
        [Benchmark(Description = "Send and receive 1 KB, same direction")]
        public byte[] SameDirection()
        {
            return _bob.ReceiveData("alice", _alice.SendMessage("bob", _data).Value).Value;
        }

        /// <summary>Encrypts and signs for a group, and decrypts as a member.</summary>
        [Benchmark(Description = "Group: encrypt and decrypt 1 KB")]
        public byte[] Group()
        {
            return _groupBob.Decrypt(_groupAlice.Encrypt(_data).Value).Value.Data;
        }

        private SecureMessaging CreateUser()
        {
            SecureMessaging user = new(new SecureMessagingOptions { Suite = Setup.Suite, CryptoProvider = Setup.Provider });
            user.CreateIdentity();
            return user;
        }
    }
}
