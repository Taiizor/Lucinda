// <copyright file="BenchmarkSetup.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.BouncyCastle;
using Lucinda.Providers;

namespace Lucinda.Benchmarks
{
    /// <summary>
    /// The combinations of cipher suite and provider that are measured.
    /// </summary>
    public sealed record BenchmarkSetup(string Name, CipherSuite Suite, ICryptoProvider Provider)
    {
        /// <summary>Gets the setups that work on this platform.</summary>
        public static IEnumerable<BenchmarkSetup> All
        {
            get
            {
                if (DotNetCryptoProvider.IsPostQuantumSupported)
                {
                    yield return new BenchmarkSetup("P384+MLKEM1024 .NET", CipherSuite.P384MLKem1024, DotNetCryptoProvider.Instance);
                }

                yield return new BenchmarkSetup("P384+MLKEM1024 BC", CipherSuite.P384MLKem1024, BouncyCastleCryptoProvider.Instance);
                yield return new BenchmarkSetup("X25519+MLKEM768 BC", CipherSuite.X25519MLKem768, BouncyCastleCryptoProvider.Instance);
                yield return new BenchmarkSetup("P384 .NET", CipherSuite.ClassicalP384, DotNetCryptoProvider.Instance);
            }
        }

        /// <inheritdoc/>
        public override string ToString()
        {
            return Name;
        }
    }
}
