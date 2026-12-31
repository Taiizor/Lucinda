// <copyright file="Primitives.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;

namespace Lucinda.BouncyCastle
{
    /// <summary>
    /// Helpers that adapt BouncyCastle to the conventions of Lucinda.
    /// </summary>
    internal static class Primitives
    {
        /// <summary>Gets a generator that takes every byte from the operating system.</summary>
        public static SecureRandom Random { get; } = new(new CryptoApiRandomGenerator());

        /// <summary>Turns the exceptions with which BouncyCastle rejects invalid input into <see cref="CryptographicException"/>.</summary>
        public static T Run<T>(Func<T> action)
        {
            try
            {
                return action();
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or CryptoException or GeneralSecurityException)
            {
                throw new CryptographicException(ex.Message, ex);
            }
        }

        public static X25519PrivateKeyParameters X25519PrivateKey(byte[] key)
        {
            return new X25519PrivateKeyParameters(RequireSize(key, X25519PrivateKeyParameters.KeySize));
        }

        public static X25519PublicKeyParameters X25519PublicKey(byte[] key)
        {
            return new X25519PublicKeyParameters(RequireSize(key, X25519PublicKeyParameters.KeySize));
        }

        public static Ed25519PrivateKeyParameters Ed25519PrivateKey(byte[] key)
        {
            return new Ed25519PrivateKeyParameters(RequireSize(key, Ed25519PrivateKeyParameters.KeySize));
        }

        public static Ed25519PublicKeyParameters Ed25519PublicKey(byte[] key)
        {
            return new Ed25519PublicKeyParameters(RequireSize(key, Ed25519PublicKeyParameters.KeySize));
        }

        public static byte[] Sign(ISigner signer, ICipherParameters key, byte[] message)
        {
            signer.Init(true, key);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.GenerateSignature();
        }

        public static bool Verify(ISigner signer, ICipherParameters key, byte[] message, byte[] signature)
        {
            signer.Init(false, key);
            signer.BlockUpdate(message, 0, message.Length);
            return signer.VerifySignature(signature);
        }

        private static byte[] RequireSize(byte[] key, int size)
        {
            return key?.Length == size ? key : throw new CryptographicException($"The key must have {size} bytes.");
        }
    }
}
