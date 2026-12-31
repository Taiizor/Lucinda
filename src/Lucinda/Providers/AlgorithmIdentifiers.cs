// <copyright file="AlgorithmIdentifiers.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
namespace Lucinda.Providers
{
    /// <summary>Diffie-Hellman algorithms that a <see cref="ICryptoProvider"/> can supply.</summary>
    public enum KeyAgreementAlgorithm
    {
        /// <summary>ECDH with NIST P-384. Public keys are uncompressed points (97 bytes), private keys are PKCS#8.</summary>
        EcdhP384 = 1,

        /// <summary>X25519 (RFC 7748). Public and private keys have 32 bytes.</summary>
        X25519 = 2,
    }

    /// <summary>Key encapsulation mechanisms that a <see cref="ICryptoProvider"/> can supply.</summary>
    public enum KeyEncapsulationAlgorithm
    {
        /// <summary>ML-KEM-768 (FIPS 203). Private keys are 64-byte seeds.</summary>
        MLKem768 = 1,

        /// <summary>ML-KEM-1024 (FIPS 203). Private keys are 64-byte seeds.</summary>
        MLKem1024 = 2,
    }

    /// <summary>Signature algorithms that a <see cref="ICryptoProvider"/> can supply.</summary>
    public enum SignatureAlgorithm
    {
        /// <summary>
        /// ECDSA with NIST P-384 and SHA-384. Public keys are uncompressed points (97 bytes), private keys are
        /// PKCS#8, signatures are r || s (96 bytes).
        /// </summary>
        EcdsaP384 = 1,

        /// <summary>Ed25519 (RFC 8032). Public and private keys have 32 bytes.</summary>
        Ed25519 = 2,

        /// <summary>ML-DSA-65 (FIPS 204) with an empty context. Private keys are 32-byte seeds.</summary>
        MLDsa65 = 3,

        /// <summary>ML-DSA-87 (FIPS 204) with an empty context. Private keys are 32-byte seeds.</summary>
        MLDsa87 = 4,
    }
}
#endif
