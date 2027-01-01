// <copyright file="AccountBenchmarks.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using BenchmarkDotNet.Attributes;
using Lucinda.BouncyCastle;
using Lucinda.Providers;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// Benchmarks for accounts with several devices, and for files.
    /// </summary>
    [MemoryDiagnoser]
    public class AccountBenchmarks
    {
        private const int FileSize = 16 * 1024 * 1024;
        private readonly byte[] _data = new byte[1024];
        private readonly List<AccountMessaging> _bob = [];
        private readonly StreamEncryption _streams = new();
        private AccountMessaging _alice = null!;
        private byte[] _key = null!;
        private byte[] _file = null!;
        private byte[] _encrypted = null!;

        /// <summary>Gets or sets the number of devices of the recipient.</summary>
        [Params(1, 3)]
        public int Devices { get; set; }

        private static ICryptoProvider Provider => DotNetCryptoProvider.IsPostQuantumSupported ? DotNetCryptoProvider.Instance : BouncyCastleCryptoProvider.Instance;

        /// <summary>Creates accounts with sessions, and a file.</summary>
        [GlobalSetup]
        public void CreateAccounts()
        {
            _alice = CreateDevice();
            _alice.CreateAccount();
            AccountMessaging phone = CreateDevice();
            phone.CreateAccount();
            _bob.Add(phone);
            while (_bob.Count < Devices)
            {
                AccountMessaging device = CreateDevice();
                device.CompleteLink(phone.AddDevice(device.CreateLinkRequest().Value).Value);
                _bob.Add(device);
            }

            _alice.SetDevices("bob", phone.GetDeviceList().Value);
            foreach ((uint number, AccountMessaging device) in phone.GetDeviceList().Value.Devices.Zip(_bob))
            {
                _alice.InitializeSession("bob", number, device.CreatePreKeyPublication().Value.TakeBundle());
            }

            _key = StreamEncryption.GenerateKey();
            _file = new byte[FileSize];
            _encrypted = Encrypt();
        }

        /// <summary>Encrypts a message of 1 KB for all devices.</summary>
        [Benchmark(Description = "Send 1 KB to all devices")]
        public AccountSendResult Send()
        {
            return _alice.Send("bob", _data).Value;
        }

        /// <summary>Encrypts a file.</summary>
        [Benchmark(Description = "Encrypt 16 MB")]
        public byte[] Encrypt()
        {
            using MemoryStream output = new(FileSize + 65536);
            _streams.EncryptAsync(new MemoryStream(_file), output, _key).GetAwaiter().GetResult();
            return output.ToArray();
        }

        /// <summary>Decrypts a file.</summary>
        [Benchmark(Description = "Decrypt 16 MB")]
        public long Decrypt()
        {
            using MemoryStream output = new(FileSize);
            return _streams.DecryptAsync(new MemoryStream(_encrypted), output, _key).GetAwaiter().GetResult().Value;
        }

        private static AccountMessaging CreateDevice()
        {
            return new AccountMessaging(new SecureMessagingOptions { CryptoProvider = Provider });
        }
    }
}
