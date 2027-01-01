// <copyright file="EndToEndEncryptionOptions.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Providers;

namespace Lucinda
{
    /// <summary>
    /// Configuration options for <see cref="EndToEndEncryption"/>.
    /// </summary>
    public sealed class EndToEndEncryptionOptions
    {
        /// <summary>
        /// Gets or sets the cipher suite. Sender and recipient need the same one.
        /// </summary>
        /// <value>The default is <see cref="CipherSuite.P384MLKem1024"/>.</value>
        public CipherSuite Suite { get; set; } = CipherSuite.P384MLKem1024;

        /// <summary>
        /// Gets or sets the provider of the public-key algorithms.
        /// </summary>
        /// <value>The default is <c>null</c>, which means <see cref="DotNetCryptoProvider"/>.</value>
        public ICryptoProvider? CryptoProvider { get; set; }
    }
}
#endif
