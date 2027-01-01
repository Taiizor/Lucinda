// <copyright file="BouncyCastleCurve25519.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Providers;
using Org.BouncyCastle.Crypto.Parameters;
using System.Security.Cryptography;

namespace Lucinda.BouncyCastle
{
    /// <summary>
    /// X25519 (RFC 7748) with BouncyCastle.
    /// </summary>
    public sealed class BouncyCastleCurve25519 : ICurve25519
    {
        private static readonly IKeyAgreement X25519 =
            BouncyCastleCryptoProvider.Instance.GetKeyAgreement(KeyAgreementAlgorithm.X25519)!;

        /// <inheritdoc/>
        public int KeySize => X25519PrivateKeyParameters.KeySize;

        /// <inheritdoc/>
        public CryptoResult<Curve25519KeyPair> GenerateKeyPair()
        {
            using AsymmetricKeyPair pair = X25519.GenerateKeyPair();
            return CryptoResult<Curve25519KeyPair>.Success(new Curve25519KeyPair(pair.PrivateKey, pair.PublicKey));
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> ComputeSharedSecret(byte[] privateKey, byte[] publicKey)
        {
            return Try(() => X25519.DeriveSharedSecret(privateKey, publicKey));
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> GetPublicKey(byte[] privateKey)
        {
            return Try(() => Primitives.X25519PrivateKey(privateKey).GeneratePublicKey().GetEncoded());
        }

        /// <summary>
        /// Checks the size of a public key, and that it does not have a low order. A key with a low order leads to a shared
        /// secret that everybody knows.
        /// </summary>
        /// <param name="publicKey">The public key.</param>
        /// <returns><c>true</c> when the key can be used.</returns>
        public bool ValidatePublicKey(byte[] publicKey)
        {
            using AsymmetricKeyPair pair = X25519.GenerateKeyPair();
            return ComputeSharedSecret(pair.PrivateKey, publicKey).IsSuccess;
        }

        private static CryptoResult<byte[]> Try(Func<byte[]> action)
        {
            try
            {
                return CryptoResult<byte[]>.Success(action());
            }
            catch (CryptographicException ex)
            {
                return CryptoResult<byte[]>.Failure(ex.Message, CryptoErrorCode.InvalidArgument);
            }
        }
    }
}
