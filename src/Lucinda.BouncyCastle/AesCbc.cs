// <copyright file="AesCbc.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Paddings;
using Org.BouncyCastle.Crypto.Parameters;

namespace Lucinda.BouncyCastle
{
    /// <summary>AES-CBC with PKCS #7 padding for platforms where .NET does not have it, which is the browser.</summary>
    internal sealed class AesCbc : IAesCbc
    {
        public static AesCbc Instance { get; } = new();

        public byte[] Encrypt(byte[] key, byte[] iv, byte[] plaintext)
        {
            return Primitives.Run(() => Process(encrypt: true, key, iv, plaintext));
        }

        public byte[] Decrypt(byte[] key, byte[] iv, byte[] ciphertext)
        {
            return Primitives.Run(() => Process(encrypt: false, key, iv, ciphertext));
        }

        private static byte[] Process(bool encrypt, byte[] key, byte[] iv, byte[] data)
        {
            PaddedBufferedBlockCipher cipher = new(new CbcBlockCipher(AesUtilities.CreateEngine()), new Pkcs7Padding());
            cipher.Init(encrypt, new ParametersWithIV(new KeyParameter(key), iv));
            return cipher.DoFinal(data);
        }
    }
}
