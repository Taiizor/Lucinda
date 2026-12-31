// <copyright file="PublicKeyBenchmarks.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using BenchmarkDotNet.Attributes;
using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Providers;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// Benchmarks for the public-key algorithms of the cipher suites. One benchmark call covers both sides: two key agreements, an
    /// encapsulation with its decapsulation, or a signature with its verification.
    /// </summary>
    public class PublicKeyBenchmarks
    {
        private readonly byte[] _message = new byte[64];

        /// <summary>Gets the available key agreements.</summary>
        public static IEnumerable<Named<IKeyAgreement>> Agreements =>
        [
            new("ECDH P-384 .NET", DotNetCryptoProvider.Instance.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384)!),
            new("X25519 BC", BouncyCastleCryptoProvider.Instance.GetKeyAgreement(KeyAgreementAlgorithm.X25519)!),
        ];

        /// <summary>Gets the available key encapsulations.</summary>
        public static IEnumerable<Named<IKeyEncapsulation>> Kems =>
            from provider in new ICryptoProvider[] { DotNetCryptoProvider.Instance, BouncyCastleCryptoProvider.Instance }
            from algorithm in Enum.GetValues<KeyEncapsulationAlgorithm>()
            let kem = provider.GetKeyEncapsulation(algorithm)
            where kem != null
            select new Named<IKeyEncapsulation>($"{algorithm} {provider.Name}", kem);

        /// <summary>Gets the available signature schemes.</summary>
        public static IEnumerable<Named<ISignatureScheme>> Signatures =>
            from provider in new ICryptoProvider[] { DotNetCryptoProvider.Instance, BouncyCastleCryptoProvider.Instance }
            from algorithm in Enum.GetValues<SignatureAlgorithm>()
            let scheme = provider.GetSignature(algorithm)
            where scheme != null
            select new Named<ISignatureScheme>($"{algorithm} {provider.Name}", scheme);

        /// <summary>Key generation and agreement of both sides.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns>The shared secret.</returns>
        [Benchmark]
        [ArgumentsSource(nameof(Agreements))]
        public byte[] KeyAgreement(Named<IKeyAgreement> algorithm)
        {
            using AsymmetricKeyPair a = algorithm.Value.GenerateKeyPair();
            using AsymmetricKeyPair b = algorithm.Value.GenerateKeyPair();
            algorithm.Value.DeriveSharedSecret(a.PrivateKey, b.PublicKey);
            return algorithm.Value.DeriveSharedSecret(b.PrivateKey, a.PublicKey);
        }

        /// <summary>Key generation, encapsulation and decapsulation.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns>The shared secret.</returns>
        [Benchmark]
        [ArgumentsSource(nameof(Kems))]
        public byte[] KeyEncapsulation(Named<IKeyEncapsulation> algorithm)
        {
            using AsymmetricKeyPair pair = algorithm.Value.GenerateKeyPair();
            algorithm.Value.Encapsulate(pair.PublicKey, out byte[] ciphertext, out _);
            return algorithm.Value.Decapsulate(pair.PrivateKey, ciphertext);
        }

        /// <summary>Key generation, signature and verification.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns><c>true</c>.</returns>
        [Benchmark]
        [ArgumentsSource(nameof(Signatures))]
        public bool Signature(Named<ISignatureScheme> algorithm)
        {
            using AsymmetricKeyPair pair = algorithm.Value.GenerateKeyPair();
            return algorithm.Value.Verify(pair.PublicKey, _message, algorithm.Value.Sign(pair.PrivateKey, _message));
        }

        /// <summary>A value with a readable name for the report.</summary>
        /// <typeparam name="T">The type of the value.</typeparam>
        /// <param name="Name">The name.</param>
        /// <param name="Value">The value.</param>
        public sealed record Named<T>(string Name, T Value)
        {
            /// <inheritdoc/>
            public override string ToString()
            {
                return Name;
            }
        }
    }
}
