// <copyright file="PemKeys.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Internal
{
    /// <summary>
    /// Converts between DER and PEM. Only the labels "PUBLIC KEY" and "PRIVATE KEY" are supported, so a private key can never be
    /// imported as a public one by mistake.
    /// </summary>
    internal static class PemKeys
    {
        public const string PublicKeyLabel = "PUBLIC KEY";
        public const string PrivateKeyLabel = "PRIVATE KEY";

        public static byte[] Encode(string label, byte[] der)
        {
            char[] pem = PemEncoding.Write(label, der);
            byte[] result = Encoding.ASCII.GetBytes(pem);
            Array.Clear(pem);
            return result;
        }

        public static byte[] Decode(string label, byte[] pem)
        {
            string text = Encoding.ASCII.GetString(pem);
            return PemEncoding.TryFind(text, out PemFields fields) && text[fields.Label] == label
                ? Convert.FromBase64String(text[fields.Base64Data])
                : throw new CryptographicException($"The data is not a PEM block with the label '{label}'.");
        }
    }
}
#endif
