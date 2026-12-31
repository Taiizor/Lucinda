// <copyright file="AuthenticatedCipher.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Utilities;
using System;
using System.Security.Cryptography;

namespace Lucinda.Internal
{
    /// <summary>
    /// AES-CBC with HMAC-SHA-512 in encrypt-then-MAC composition, the construction that the Double Ratchet
    /// specification recommends (section 7.2). Compared with AES-GCM it commits to the key and does not
    /// fail catastrophically when a key is used more than once.
    /// </summary>
    /// <remarks>
    /// Encryption and MAC keys are derived separately with HKDF. The output is IV || ciphertext || tag.
    /// The MAC covers the length of the associated data, so bytes cannot be moved between the
    /// associated data and the ciphertext.
    /// </remarks>
    internal static class AuthenticatedCipher
    {
        public const int IvSize = 16;
        public const int TagSize = 32;
        public const int Overhead = IvSize + TagSize;
        private const int MacKeySize = 64;

        /// <summary>Gets the size of the output for a plaintext of the given size.</summary>
        public static int EncryptedSize(int plaintextSize)
        {
            return Overhead + (((plaintextSize / IvSize) + 1) * IvSize);
        }

        public static byte[] Encrypt(byte[] key, string label, byte[] plaintext, byte[] associatedData, int aesKeySize = 32)
        {
            DeriveKeys(key, label, aesKeySize, out byte[] encryptionKey, out byte[] macKey);
            try
            {
                using Aes aes = Aes.Create();
                aes.Key = encryptionKey;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                byte[] iv = SecureRandom.GenerateBytes(IvSize);
                aes.IV = iv;

                using ICryptoTransform encryptor = aes.CreateEncryptor();
                byte[] ciphertext = encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
                byte[] tag = ComputeTag(macKey, associatedData, iv, ciphertext);
                return CryptoHelpers.Concatenate(iv, ciphertext, tag);
            }
            finally
            {
                CryptoHelpers.SecureClear(encryptionKey);
                CryptoHelpers.SecureClear(macKey);
            }
        }

        /// <summary>
        /// Returns the plaintext, or <c>null</c> when authentication fails.
        /// </summary>
        public static byte[]? TryDecrypt(byte[] key, string label, byte[] data, byte[] associatedData, int aesKeySize = 32)
        {
            int ciphertextLength = data.Length - Overhead;
            if (ciphertextLength < IvSize || ciphertextLength % IvSize != 0)
            {
                return null;
            }

            DeriveKeys(key, label, aesKeySize, out byte[] encryptionKey, out byte[] macKey);
            try
            {
                byte[] iv = Slice(data, 0, IvSize);
                byte[] ciphertext = Slice(data, IvSize, ciphertextLength);
                byte[] tag = Slice(data, IvSize + ciphertextLength, TagSize);

                if (!CryptoHelpers.ConstantTimeEquals(tag, ComputeTag(macKey, associatedData, iv, ciphertext)))
                {
                    return null;
                }

                using Aes aes = Aes.Create();
                aes.Key = encryptionKey;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;
                aes.IV = iv;
                using ICryptoTransform decryptor = aes.CreateDecryptor();
                return decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
            }
            finally
            {
                CryptoHelpers.SecureClear(encryptionKey);
                CryptoHelpers.SecureClear(macKey);
            }
        }

        public static byte[] Decrypt(byte[] key, string label, byte[] data, byte[] associatedData)
        {
            return TryDecrypt(key, label, data, associatedData)
                ?? throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "Message authentication failed.");
        }

        private static void DeriveKeys(byte[] key, string label, int aesKeySize, out byte[] encryptionKey, out byte[] macKey)
        {
            byte[] derived = Kdf.Hkdf(key, null, label, aesKeySize + MacKeySize);
            encryptionKey = Slice(derived, 0, aesKeySize);
            macKey = Slice(derived, aesKeySize, MacKeySize);
            CryptoHelpers.SecureClear(derived);
        }

        private static byte[] ComputeTag(byte[] macKey, byte[] associatedData, byte[] iv, byte[] ciphertext)
        {
            byte[] length = new byte[8];
            long value = associatedData.Length;
            for (int i = 7; i >= 0; i--)
            {
                length[i] = (byte)value;
                value >>= 8;
            }

            byte[] full = Kdf.Hmac(macKey, CryptoHelpers.Concatenate(length, associatedData, iv, ciphertext));
            return Slice(full, 0, TagSize);
        }

        private static byte[] Slice(byte[] source, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(source, offset, result, 0, length);
            return result;
        }
    }
}
