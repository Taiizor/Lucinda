// <copyright file="IAesCbc.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.Abstractions
{
    /// <summary>
    /// AES in CBC mode with PKCS #7 padding. Implementations must be thread-safe, must accept keys with 128, 192 and 256 bits, and must
    /// throw <see cref="System.Security.Cryptography.CryptographicException"/> for invalid keys and ciphertexts.
    /// </summary>
    /// <remarks>
    /// This is only the bare cipher. Lucinda adds the authentication and checks it before it decrypts anything.
    /// </remarks>
    public interface IAesCbc
    {
        /// <summary>Encrypts data.</summary>
        /// <param name="key">The key.</param>
        /// <param name="iv">The initialization vector (16 bytes).</param>
        /// <param name="plaintext">The data to encrypt.</param>
        /// <returns>The ciphertext without the initialization vector.</returns>
        byte[] Encrypt(byte[] key, byte[] iv, byte[] plaintext);

        /// <summary>Decrypts data.</summary>
        /// <param name="key">The key.</param>
        /// <param name="iv">The initialization vector (16 bytes).</param>
        /// <param name="ciphertext">The data to decrypt, without the initialization vector.</param>
        /// <returns>The plaintext.</returns>
        byte[] Decrypt(byte[] key, byte[] iv, byte[] ciphertext);
    }
}
