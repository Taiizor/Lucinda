// <copyright file="EndToEndEncryptionBenchmarks.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using BenchmarkDotNet.Attributes;
using Lucinda.Abstractions;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// Benchmarks for encryption without sessions.
    /// </summary>
    [MemoryDiagnoser]
    public class EndToEndEncryptionBenchmarks
    {
        private byte[] _data = null!;
        private EndToEndEncryption _e2ee = null!;
        private AsymmetricKeyPair _recipient = null!;
        private AsymmetricKeyPair _sender = null!;
        private byte[] _encrypted = null!;
        private byte[] _signed = null!;

        /// <summary>Gets or sets the measured setup.</summary>
        [ParamsSource(nameof(Setups))]
        public BenchmarkSetup Setup { get; set; } = null!;

        /// <summary>Gets the setups.</summary>
        public static IEnumerable<BenchmarkSetup> Setups => BenchmarkSetup.All;

        /// <summary>Gets or sets the size of the data.</summary>
        [Params(1024, 1024 * 1024)]
        public int Size { get; set; }

        /// <summary>Creates keys and messages.</summary>
        [GlobalSetup]
        public void CreateKeys()
        {
            _data = new byte[Size];
            _e2ee = new EndToEndEncryption(new EndToEndEncryptionOptions { Suite = Setup.Suite, CryptoProvider = Setup.Provider });
            _recipient = _e2ee.GenerateKeyPair().Value;
            _sender = _e2ee.GenerateSigningKeyPair().Value;
            _encrypted = Encrypt();
            _signed = EncryptAndSign();
        }

        /// <summary>Generates a key pair for encryption.</summary>
        [Benchmark(Description = "Generate key pair")]
        public AsymmetricKeyPair GenerateKeyPair()
        {
            return _e2ee.GenerateKeyPair().Value;
        }

        /// <summary>Encrypts.</summary>
        [Benchmark(Description = "Encrypt")]
        public byte[] Encrypt()
        {
            return _e2ee.EncryptData(_data, _recipient.PublicKey).Value;
        }

        /// <summary>Decrypts.</summary>
        [Benchmark(Description = "Decrypt")]
        public byte[] Decrypt()
        {
            return _e2ee.DecryptData(_encrypted, _recipient.PrivateKey).Value;
        }

        /// <summary>Encrypts and signs.</summary>
        [Benchmark(Description = "Encrypt and sign")]
        public byte[] EncryptAndSign()
        {
            return _e2ee.EncryptAndSign(_data, _recipient.PublicKey, _sender.PrivateKey).Value;
        }

        /// <summary>Decrypts and verifies.</summary>
        [Benchmark(Description = "Decrypt and verify")]
        public byte[] DecryptAndVerify()
        {
            return _e2ee.DecryptAndVerify(_signed, _recipient.PrivateKey, _sender.PublicKey).Value;
        }
    }
}
