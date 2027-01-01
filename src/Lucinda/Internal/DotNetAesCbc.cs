// <copyright file="DotNetAesCbc.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Security.Cryptography;

namespace Lucinda.Internal
{
    /// <summary>AES-CBC from .NET, which is available everywhere except in the browser.</summary>
    internal sealed class DotNetAesCbc : IAesCbc
    {
        public static DotNetAesCbc Instance { get; } = new();

        public byte[] Encrypt(byte[] key, byte[] iv, byte[] plaintext)
        {
            using Aes aes = Create(key, iv);
            using ICryptoTransform encryptor = aes.CreateEncryptor();
            return encryptor.TransformFinalBlock(plaintext, 0, plaintext.Length);
        }

        public byte[] Decrypt(byte[] key, byte[] iv, byte[] ciphertext)
        {
            using Aes aes = Create(key, iv);
            using ICryptoTransform decryptor = aes.CreateDecryptor();
            return decryptor.TransformFinalBlock(ciphertext, 0, ciphertext.Length);
        }

        private static Aes Create(byte[] key, byte[] iv)
        {
            Aes aes = Aes.Create();
            aes.Key = key;
            aes.IV = iv;
            aes.Mode = CipherMode.CBC;
            aes.Padding = PaddingMode.PKCS7;
            return aes;
        }
    }
}
