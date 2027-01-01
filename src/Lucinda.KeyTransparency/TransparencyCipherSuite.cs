// <copyright file="TransparencyCipherSuite.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// The algorithms of a transparency log. Both suites use SHA-256. Neither can resist a quantum computer: the draft does not define a suite that does.
    /// </summary>
    public enum TransparencyCipherSuite
    {
        /// <summary>KT_128_SHA256_P256: ECDSA and ECVRF with the curve P-256.</summary>
        P256 = 1,

        /// <summary>KT_128_SHA256_Ed25519: Ed25519, and ECVRF with the curve edwards25519.</summary>
        Ed25519 = 2,
    }
}
