// <copyright file="Pbkdf2KeyDerivation.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NETFRAMEWORK || NETSTANDARD
using System;
using System.Security.Cryptography;
using System.Text;
#else
using System.Security.Cryptography;
using System.Text;
#endif

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.KeyDerivation
{
    /// <summary>
    /// Provides PBKDF2 (Password-Based Key Derivation Function 2) key derivation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// PBKDF2 is designed for deriving cryptographic keys from passwords.
    /// It applies a pseudorandom function (typically HMAC) many times to increase
    /// the computational cost of brute-force attacks.
    /// </para>
    /// <para>
    /// Recommended parameters:
    /// <list type="bullet">
    /// <item><description>Salt: At least 16 bytes (128 bits)</description></item>
    /// <item><description>Iterations: At least 100,000 for interactive use, 600,000+ for non-interactive</description></item>
    /// <item><description>Hash: SHA-256 or SHA-512</description></item>
    /// </list>
    /// </para>
    /// </remarks>
    /// <remarks>
    /// Initializes a new instance of the <see cref="Pbkdf2KeyDerivation"/> class.
    /// </remarks>
    /// <param name="hashAlgorithm">The hash algorithm to use. Default is SHA-256.</param>
    public sealed class Pbkdf2KeyDerivation(HashAlgorithmName? hashAlgorithm = null) : IKeyDerivation
    {
        /// <summary>
        /// The minimum recommended number of iterations.
        /// </summary>
        public const int MinimumRecommendedIterations = 100000;

        /// <summary>
        /// The default number of iterations.
        /// </summary>
        public const int DefaultIterations = 600000;

        /// <summary>
        /// The default salt length in bytes.
        /// </summary>
        public const int DefaultSaltLength = 32;

        private readonly HashAlgorithmName _hashAlgorithm = hashAlgorithm ?? HashAlgorithmName.SHA256;
        private bool _disposed;

        /// <inheritdoc/>
        public string AlgorithmName => $"PBKDF2-{_hashAlgorithm.Name}";

        /// <inheritdoc/>
        public CryptoResult<byte[]> DeriveKey(string password, byte[] salt, int iterations, int derivedKeyLength)
        {
            ThrowIfDisposed();

            if (string.IsNullOrEmpty(password))
            {
                return CryptoResult<byte[]>.Failure("Password cannot be null or empty.");
            }

            if (salt == null || salt.Length == 0)
            {
                return CryptoResult<byte[]>.Failure("Salt cannot be null or empty.");
            }

            if (iterations < 1)
            {
                return CryptoResult<byte[]>.Failure("Iterations must be at least 1.");
            }

            if (derivedKeyLength < 1)
            {
                return CryptoResult<byte[]>.Failure("Derived key length must be at least 1 byte.");
            }

            try
            {
                byte[] derivedKey = Derive(Encoding.UTF8.GetBytes(password), salt, iterations, derivedKeyLength);
                return CryptoResult<byte[]>.Success(derivedKey);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Key derivation failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> DeriveKey(byte[] inputKeyMaterial, byte[]? salt, byte[]? info, int derivedKeyLength)
        {
            ThrowIfDisposed();

            // For PBKDF2, we use the input key material as the "password"
            // The info parameter is not directly supported by PBKDF2,
            // so we concatenate it with the salt for domain separation
            if (inputKeyMaterial == null || inputKeyMaterial.Length == 0)
            {
                return CryptoResult<byte[]>.Failure("Input key material cannot be null or empty.");
            }

            if (salt == null || salt.Length == 0)
            {
                return CryptoResult<byte[]>.Failure("Salt cannot be null or empty. A generated salt would be lost.", CryptoErrorCode.InvalidArgument);
            }

            if (derivedKeyLength < 1)
            {
                return CryptoResult<byte[]>.Failure("Derived key length must be at least 1 byte.");
            }

            try
            {
                // The length keeps the salt and the info apart.
                byte[] effectiveSalt = salt;
                if (info != null && info.Length > 0)
                {
                    using WireWriter writer = new();
                    effectiveSalt = writer.Vector(salt).Raw(info).ToArray();
                }

                byte[] derivedKey = Derive(inputKeyMaterial, effectiveSalt, DefaultIterations, derivedKeyLength);
                return CryptoResult<byte[]>.Success(derivedKey);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Key derivation failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> GenerateSalt(int saltLength)
        {
            ThrowIfDisposed();

            if (saltLength < 1)
            {
                return CryptoResult<byte[]>.Failure("Salt length must be at least 1 byte.");
            }

            try
            {
                byte[] salt = SecureRandom.GenerateSalt(saltLength);
                return CryptoResult<byte[]>.Success(salt);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Salt generation failed: {ex.Message}");
            }
        }

        /// <summary>
        /// Derives a key from a password with the recommended default parameters.
        /// </summary>
        /// <param name="password">The password to derive the key from.</param>
        /// <param name="salt">The salt to use. If null, a new salt will be generated.</param>
        /// <param name="derivedKeyLength">The desired length of the derived key in bytes.</param>
        /// <returns>
        /// A <see cref="CryptoResult{T}"/> containing a tuple of (derived key, salt) on success,
        /// or an error message on failure.
        /// </returns>
        public CryptoResult<(byte[] Key, byte[] Salt)> DeriveKeyWithDefaults(
            string password,
            byte[]? salt = null,
            int derivedKeyLength = 32)
        {
            ThrowIfDisposed();

            if (string.IsNullOrEmpty(password))
            {
                return CryptoResult<(byte[], byte[])>.Failure("Password cannot be null or empty.");
            }

            try
            {
                byte[] effectiveSalt = salt ?? SecureRandom.GenerateSalt(DefaultSaltLength);
                CryptoResult<byte[]> result = DeriveKey(password, effectiveSalt, DefaultIterations, derivedKeyLength);

                if (result.IsFailure)
                {
                    return CryptoResult<(byte[], byte[])>.Failure(result.Error);
                }

                return CryptoResult<(byte[], byte[])>.Success((result.Value, effectiveSalt));
            }
            catch (Exception ex)
            {
                return CryptoResult<(byte[], byte[])>.Failure($"Key derivation failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _disposed = true;
        }

        private byte[] Derive(byte[] password, byte[] salt, int iterations, int length)
        {
#if NET6_0_OR_GREATER
            return Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, _hashAlgorithm, length);
#elif NETSTANDARD2_0
            // Rfc2898DeriveBytes only has SHA-1 here, so this is PBKDF2 (RFC 8018) with the configured hash.
            using HMAC hmac = _hashAlgorithm.Name switch
            {
                "SHA256" => new HMACSHA256(password),
                "SHA384" => new HMACSHA384(password),
                "SHA512" => new HMACSHA512(password),
                _ => throw new NotSupportedException($"Hash algorithm {_hashAlgorithm.Name} is not supported."),
            };
            byte[] result = new byte[length];
            for (int block = 1, offset = 0; offset < length; block++)
            {
                byte[] counter = [(byte)(block >> 24), (byte)(block >> 16), (byte)(block >> 8), (byte)block];
                byte[] current = hmac.ComputeHash(CryptoHelpers.Concatenate(salt, counter));
                byte[] sum = (byte[])current.Clone();
                for (int i = 1; i < iterations; i++)
                {
                    current = hmac.ComputeHash(current);
                    for (int j = 0; j < sum.Length; j++)
                    {
                        sum[j] ^= current[j];
                    }
                }

                int count = Math.Min(sum.Length, length - offset);
                Array.Copy(sum, 0, result, offset, count);
                offset += count;
            }

            return result;
#else
            using Rfc2898DeriveBytes pbkdf2 = new(password, salt, iterations, _hashAlgorithm);
            return pbkdf2.GetBytes(length);
#endif
        }

        private void ThrowIfDisposed()
        {
#if NET7_0_OR_GREATER
            ObjectDisposedException.ThrowIf(_disposed, this);
#else
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(Pbkdf2KeyDerivation));
            }
#endif
        }
    }
}