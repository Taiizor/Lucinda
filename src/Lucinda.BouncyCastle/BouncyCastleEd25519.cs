// <copyright file="BouncyCastleEd25519.cs" company="Lucinda">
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
    /// Ed25519 (RFC 8032) with BouncyCastle.
    /// </summary>
    public sealed class BouncyCastleEd25519 : IEdDSA
    {
        private static readonly ISignatureScheme Ed25519 =
            BouncyCastleCryptoProvider.Instance.GetSignature(SignatureAlgorithm.Ed25519)!;

        /// <inheritdoc/>
        public int PrivateKeySize => Ed25519PrivateKeyParameters.KeySize;

        /// <inheritdoc/>
        public int PublicKeySize => Ed25519PublicKeyParameters.KeySize;

        /// <inheritdoc/>
        public int SignatureSize => Ed25519PrivateKeyParameters.SignatureSize;

        /// <inheritdoc/>
        public CryptoResult<EdDSAKeyPair> GenerateKeyPair()
        {
            using AsymmetricKeyPair pair = Ed25519.GenerateKeyPair();
            return CryptoResult<EdDSAKeyPair>.Success(new EdDSAKeyPair(pair.PrivateKey, pair.PublicKey));
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> Sign(byte[] privateKey, byte[] message)
        {
            return Try(() => Ed25519.Sign(privateKey, Required(message)));
        }

        /// <inheritdoc/>
        public CryptoResult<bool> Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            return Try(() => Ed25519.Verify(publicKey, Required(message), Required(signature)));
        }

        /// <inheritdoc/>
        public CryptoResult<byte[]> GetPublicKey(byte[] privateKey)
        {
            return Try(() => Primitives.Ed25519PrivateKey(privateKey).GeneratePublicKey().GetEncoded());
        }

        private static byte[] Required(byte[] value)
        {
            return value ?? throw new CryptographicException("The message and the signature are required.");
        }

        private static CryptoResult<T> Try<T>(Func<T> action)
        {
            try
            {
                return CryptoResult<T>.Success(action());
            }
            catch (CryptographicException ex)
            {
                return CryptoResult<T>.Failure(ex.Message, CryptoErrorCode.InvalidArgument);
            }
        }
    }
}
