// <copyright file="KeyFormat.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.Abstractions
{
    /// <summary>
    /// Specifies the format for exporting or importing cryptographic keys.
    /// </summary>
    public enum KeyFormat
    {
        /// <summary>
        /// PKCS#8 format for private keys.
        /// This is the standard format for storing private key information.
        /// </summary>
        Pkcs8 = 1,

        /// <summary>
        /// Subject Public Key Info (SPKI) format for public keys.
        /// This is the standard X.509 format for public keys.
        /// </summary>
        SubjectPublicKeyInfo = 2,

        /// <summary>
        /// RSA-specific format (RSAParameters structure).
        /// Contains the RSA key components directly.
        /// </summary>
        RsaParameters = 3,

        /// <summary>
        /// PEM text in ASCII. Public keys have the label "PUBLIC KEY", private keys have the label "PRIVATE KEY".
        /// Commonly used for text-based key storage and transmission.
        /// </summary>
        Pem = 5
    }
}