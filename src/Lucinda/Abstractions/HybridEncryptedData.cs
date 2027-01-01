// <copyright file="HybridEncryptedData.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NETFRAMEWORK || NETSTANDARD
using System;
#endif

using Lucinda.Internal;

namespace Lucinda.Abstractions
{
    /// <summary>
    /// Represents the result of hybrid encryption, containing the encapsulated key and encrypted data.
    /// </summary>
    /// <remarks>
    /// This class encapsulates all the components needed to decrypt hybrid-encrypted data:
    /// <list type="bullet">
    /// <item><description>The encrypted symmetric key (encrypted with the recipient's public key)</description></item>
    /// <item><description>The encrypted data (encrypted with the symmetric key)</description></item>
    /// <item><description>Any additional metadata required for decryption</description></item>
    /// </list>
    /// </remarks>
    /// <remarks>
    /// Initializes a new instance of the <see cref="HybridEncryptedData"/> class.
    /// </remarks>
    /// <param name="encapsulatedKey">The asymmetrically encrypted symmetric key.</param>
    /// <param name="ciphertext">The symmetrically encrypted data (including IV/nonce and tag).</param>
    /// <exception cref="ArgumentNullException">
    /// Thrown when <paramref name="encapsulatedKey"/> or <paramref name="ciphertext"/> is null.
    /// </exception>
    public sealed class HybridEncryptedData(byte[] encapsulatedKey, byte[] ciphertext)
    {
        private const int CurrentVersion = 1;

        /// <summary>
        /// Gets the encapsulated (asymmetrically encrypted) symmetric key.
        /// </summary>
        /// <value>The encrypted symmetric key bytes.</value>
        public byte[] EncapsulatedKey { get; } = encapsulatedKey ?? throw new ArgumentNullException(nameof(encapsulatedKey));

        /// <summary>
        /// Gets the symmetrically encrypted ciphertext.
        /// </summary>
        /// <value>The encrypted data bytes (including IV/nonce and authentication tag).</value>
        public byte[] Ciphertext { get; } = ciphertext ?? throw new ArgumentNullException(nameof(ciphertext));

        /// <summary>
        /// Gets or sets the version identifier for the encryption format.
        /// </summary>
        /// <value>The format version (default is 1).</value>
        public int Version => CurrentVersion;

        /// <summary>
        /// Gets or sets optional metadata associated with the encrypted data.
        /// </summary>
        /// <value>Additional metadata bytes, or null if not present.</value>
        public byte[]? Metadata { get; set; }

        /// <summary>
        /// Serializes the encrypted data to a single byte array for storage or transmission.
        /// </summary>
        /// <returns>A byte array containing all encrypted data components.</returns>
        /// <remarks>
        /// The serialization format:
        /// [4 bytes: version][4 bytes: key length][key data][4 bytes: ciphertext length][ciphertext][metadata if present]
        /// </remarks>
        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            return writer
                .UInt32((uint)Version)
                .Vector(EncapsulatedKey)
                .Vector(Ciphertext)
                .Vector(Metadata ?? [])
                .ToArray();
        }

        /// <summary>
        /// Deserializes encrypted data from a byte array.
        /// </summary>
        /// <param name="data">The serialized encrypted data.</param>
        /// <returns>
        /// A <see cref="CryptoResult{T}"/> containing the deserialized <see cref="HybridEncryptedData"/> on success,
        /// or an error message on failure.
        /// </returns>
        public static CryptoResult<HybridEncryptedData> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<HybridEncryptedData>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the encrypted data", () =>
                {
                    WireReader reader = new(data);
                    uint version = reader.UInt32();
                    if (version != CurrentVersion)
                    {
                        throw new ProtocolException(CryptoErrorCode.InvalidFormat, $"Unsupported version: {version}.");
                    }

                    byte[] encapsulatedKey = reader.Vector();
                    byte[] ciphertext = reader.Vector();
                    byte[] metadata = reader.Vector();
                    reader.End();
                    return new HybridEncryptedData(encapsulatedKey, ciphertext)
                    {
                        Metadata = metadata.Length > 0 ? metadata : null,
                    };
                });
        }
    }
}
