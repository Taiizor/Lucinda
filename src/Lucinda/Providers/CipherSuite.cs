// <copyright file="CipherSuite.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
namespace Lucinda.Providers
{
    /// <summary>
    /// The set of algorithms that a key, session or message uses. The value is part of every message and of
    /// every key derivation, so a message can never be interpreted under another suite.
    /// </summary>
    public enum CipherSuite : ushort
    {
        /// <summary>
        /// ECDH P-384 with ML-KEM-1024, ECDSA P-384 with ML-DSA-87. This is the default.
        /// Both the classical and the post-quantum algorithm have to be broken to break the suite.
        /// </summary>
        P384MLKem1024 = 0x0001,

        /// <summary>
        /// X25519 with ML-KEM-768, Ed25519 with ML-DSA-65. Smaller and faster than the default.
        /// Needs a provider for X25519 and Ed25519, such as the Lucinda.BouncyCastle package.
        /// </summary>
        X25519MLKem768 = 0x0002,

        /// <summary>
        /// ECDH and ECDSA with P-384 and no post-quantum protection. Traffic that is recorded today can be
        /// decrypted by a future quantum computer. Lucinda never selects this suite by itself.
        /// </summary>
        ClassicalP384 = 0x8001,
    }
}
#endif
