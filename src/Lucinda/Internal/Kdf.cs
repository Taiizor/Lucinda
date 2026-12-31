// <copyright file="Kdf.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Security.Cryptography;
using System.Text;
#if !NET5_0_OR_GREATER
using Lucinda.KeyDerivation;
#endif

namespace Lucinda.Internal
{
    /// <summary>
    /// The key derivation functions of the protocol. All of them use SHA-512.
    /// </summary>
    internal static class Kdf
    {
        public const int KeySize = 32;

        /// <summary>HKDF-SHA-512 (RFC 5869).</summary>
        public static byte[] Hkdf(byte[] inputKeyMaterial, byte[]? salt, byte[] info, int length)
        {
#if NET5_0_OR_GREATER
            return HKDF.DeriveKey(HashAlgorithmName.SHA512, inputKeyMaterial, length, salt, info);
#else
            using HkdfKeyDerivation hkdf = new(HashAlgorithmName.SHA512);
            return hkdf.DeriveKey(inputKeyMaterial, salt, info, length).Value;
#endif
        }

        public static byte[] Hkdf(byte[] inputKeyMaterial, byte[]? salt, string info, int length)
        {
            return Hkdf(inputKeyMaterial, salt, Encoding.ASCII.GetBytes(info), length);
        }

        /// <summary>HMAC-SHA-512.</summary>
        public static byte[] Hmac(byte[] key, byte[] data)
        {
            return Utilities.CryptoHelpers.ComputeHmacSha512(key, data);
        }

        /// <summary>
        /// Refuses a key that has been wiped. This would be an error in Lucinda. Without the check, a message could be encrypted with a key
        /// that everybody knows.
        /// </summary>
        public static byte[] RequireKey(byte[] key)
        {
            int combined = 0;
            foreach (byte b in key)
            {
                combined |= b;
            }

            return combined != 0 ? key : throw new CryptographicException("The key has been wiped.");
        }

        public static byte[] Hash(byte[] data)
        {
            return Utilities.CryptoHelpers.ComputeSha512(data);
        }

        /// <summary>
        /// Splits <paramref name="source"/> into 32-byte keys and wipes it.
        /// </summary>
        public static byte[][] SplitKeys(byte[] source)
        {
            byte[][] keys = new byte[source.Length / KeySize][];
            for (int i = 0; i < keys.Length; i++)
            {
                keys[i] = new byte[KeySize];
                System.Buffer.BlockCopy(source, i * KeySize, keys[i], 0, KeySize);
            }

            Utilities.CryptoHelpers.SecureClear(source);
            return keys;
        }
    }
}
