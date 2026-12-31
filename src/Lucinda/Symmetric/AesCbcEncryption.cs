// <copyright file="AesCbcEncryption.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NETFRAMEWORK || NETSTANDARD
using System;
#endif

using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.Symmetric
{
    /// <summary>
    /// Provides AES-CBC (Cipher Block Chaining) encryption with optional HMAC authentication.
    /// </summary>
    /// <remarks>
    /// <para>
    /// By default the data is authenticated with HMAC-SHA-512 in encrypt-then-MAC composition. The keys for encryption and
    /// authentication are derived from the given key. The output is IV (16 bytes), ciphertext and tag (32 bytes).
    /// </para>
    /// <para>
    /// Without HMAC an attacker can change the data unnoticed, and may be able to decrypt it by watching which changes cause
    /// errors. Turn HMAC off only to exchange data with a system that needs it. The output is then IV and ciphertext.
    /// </para>
    /// </remarks>
    public sealed class AesCbcEncryption : ISymmetricEncryption
    {
        /// <summary>
        /// The IV size in bytes for CBC mode (16 bytes = 128 bits).
        /// </summary>
        public const int IvSizeBytes = 16;

        private const string KeyLabel = "Lucinda-2.0/AES-CBC-HMAC-SHA-512";
        private const string NoAssociatedData = "Associated data needs HMAC. Create the instance with useHmac: true.";

        private readonly IAesCbc _cipher;
        private readonly byte[] _key;
        private readonly bool _useHmac;
        private bool _disposed;

        /// <summary>
        /// Initializes a new instance of the <see cref="AesCbcEncryption"/> class with a randomly generated key.
        /// </summary>
        /// <param name="keySizeInBits">The key size in bits (128, 192, or 256). Default is 256.</param>
        /// <param name="useHmac">Whether to use HMAC authentication. Default is true.</param>
        /// <param name="cipher">The AES implementation, or <c>null</c> for the one of .NET. The browser needs the one of Lucinda.BouncyCastle.</param>
        /// <exception cref="ArgumentException">Thrown when the key size is not valid.</exception>
        public AesCbcEncryption(int keySizeInBits = 256, bool useHmac = true, IAesCbc? cipher = null)
        {
            ValidateKeySize(keySizeInBits);
            KeySizeInBits = keySizeInBits;
            _useHmac = useHmac;
            _cipher = cipher ?? DotNetAesCbc.Instance;
            _key = SecureRandom.GenerateKey(keySizeInBits);
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AesCbcEncryption"/> class with the specified key.
        /// </summary>
        /// <param name="key">The AES key to use for encryption and decryption.</param>
        /// <param name="useHmac">Whether to use HMAC authentication. Default is true.</param>
        /// <param name="cipher">The AES implementation, or <c>null</c> for the one of .NET. The browser needs the one of Lucinda.BouncyCastle.</param>
        /// <exception cref="ArgumentNullException">Thrown when <paramref name="key"/> is null.</exception>
        /// <exception cref="ArgumentException">Thrown when the key size is not valid.</exception>
        public AesCbcEncryption(byte[] key, bool useHmac = true, IAesCbc? cipher = null)
        {
#if NET6_0_OR_GREATER
            ArgumentNullException.ThrowIfNull(key);
#else
            if (key == null)
            {
                throw new ArgumentNullException(nameof(key));
            }
#endif

            int keySizeInBits = key.Length * 8;
            ValidateKeySize(keySizeInBits);

            KeySizeInBits = keySizeInBits;
            _useHmac = useHmac;
            _cipher = cipher ?? DotNetAesCbc.Instance;
            _key = new byte[key.Length];
            Array.Copy(key, _key, key.Length);
        }

        /// <inheritdoc/>
        public string AlgorithmName => _useHmac ? $"AES-CBC-HMAC-{KeySizeInBits}" : $"AES-CBC-{KeySizeInBits}";

        /// <inheritdoc/>
        public int KeySizeInBits { get; }

        /// <inheritdoc/>
        public int BlockSizeInBits => 128;

        /// <inheritdoc/>
        public CryptoResult<byte[]> Encrypt(byte[] plaintext)
        {
            return Encrypt(plaintext, null);
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> Encrypt(byte[] plaintext, byte[]? associatedData)
        {
            ThrowIfDisposed();

            if (plaintext == null)
            {
                return CryptoResult<byte[]>.Failure("Plaintext cannot be null.");
            }

            if (!_useHmac && associatedData != null && associatedData.Length > 0)
            {
                return CryptoResult<byte[]>.Failure(NoAssociatedData, CryptoErrorCode.InvalidArgument);
            }

            try
            {
                if (_useHmac)
                {
                    return CryptoResult<byte[]>.Success(
                        new AuthenticatedCipher(_cipher).Encrypt(_key, KeyLabel, plaintext, associatedData ?? [], _key.Length));
                }

                byte[] iv = SecureRandom.GenerateNonce(IvSizeBytes);
                return CryptoResult<byte[]>.Success(CryptoHelpers.Concatenate(iv, _cipher.Encrypt(_key, iv, plaintext)));
            }
            catch (PlatformNotSupportedException ex)
            {
                return CryptoResult<byte[]>.Failure($"Encryption failed: {ex.Message}", CryptoErrorCode.AlgorithmUnavailable);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Encryption failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> Decrypt(byte[] ciphertext)
        {
            return Decrypt(ciphertext, null);
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> Decrypt(byte[] encryptedData, byte[]? associatedData)
        {
            ThrowIfDisposed();

            if (encryptedData == null)
            {
                return CryptoResult<byte[]>.Failure("Encrypted data cannot be null.");
            }

            if (!_useHmac && associatedData != null && associatedData.Length > 0)
            {
                return CryptoResult<byte[]>.Failure(NoAssociatedData, CryptoErrorCode.InvalidArgument);
            }

            try
            {
                if (_useHmac)
                {
                    byte[]? authenticated = new AuthenticatedCipher(_cipher).TryDecrypt(_key, KeyLabel, encryptedData, associatedData ?? [], _key.Length);
                    return authenticated != null
                        ? CryptoResult<byte[]>.Success(authenticated)
                        : CryptoResult<byte[]>.Failure(
                            "Authentication failed: HMAC verification failed.",
                            CryptoErrorCode.AuthenticationFailed);
                }

                if (encryptedData.Length < 2 * IvSizeBytes)
                {
                    return CryptoResult<byte[]>.Failure("Encrypted data is too short.", CryptoErrorCode.InvalidFormat);
                }

                byte[] iv = new byte[IvSizeBytes];
                byte[] ciphertext = new byte[encryptedData.Length - IvSizeBytes];
                Array.Copy(encryptedData, 0, iv, 0, iv.Length);
                Array.Copy(encryptedData, iv.Length, ciphertext, 0, ciphertext.Length);
                return CryptoResult<byte[]>.Success(_cipher.Decrypt(_key, iv, ciphertext));
            }
            catch (PlatformNotSupportedException ex)
            {
                return CryptoResult<byte[]>.Failure($"Decryption failed: {ex.Message}", CryptoErrorCode.AlgorithmUnavailable);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Decryption failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> GenerateKey()
        {
            ThrowIfDisposed();

            try
            {
                byte[] key = SecureRandom.GenerateKey(KeySizeInBits);
                return CryptoResult<byte[]>.Success(key);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"Key generation failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> GenerateIV()
        {
            ThrowIfDisposed();

            try
            {
                byte[] iv = SecureRandom.GenerateNonce(IvSizeBytes);
                return CryptoResult<byte[]>.Success(iv);
            }
            catch (Exception ex)
            {
                return CryptoResult<byte[]>.Failure($"IV generation failed: {ex.Message}");
            }
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            CryptoHelpers.SecureClear(_key);
            _disposed = true;
        }

        private static void ValidateKeySize(int keySizeInBits)
        {
            if (keySizeInBits is not 128 and not 192 and not 256)
            {
                throw new ArgumentException("Key size must be 128, 192, or 256 bits.", nameof(keySizeInBits));
            }
        }

        private void ThrowIfDisposed()
        {
#if NET7_0_OR_GREATER
            ObjectDisposedException.ThrowIf(_disposed, this);
#else
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(AesCbcEncryption));
            }
#endif
        }
    }
}