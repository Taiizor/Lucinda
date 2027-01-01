// <copyright file="HybridSigner.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Providers;
using System.Security.Cryptography;

namespace Lucinda.Internal
{
    /// <summary>
    /// Signs with a classical and a post-quantum algorithm. A signature is valid only when both parts are.
    /// The scheme name and the purpose are part of the signed message, so neither part can be reused
    /// as a signature under another scheme or for another purpose.
    /// </summary>
    internal sealed class HybridSigner(string schemeName, ISignatureScheme classical, ISignatureScheme? postQuantum)
    {
        public int PublicKeySize => classical.PublicKeySize + (postQuantum?.PublicKeySize ?? 0);

        public int SignatureSize => classical.SignatureSize + (postQuantum?.SignatureSize ?? 0);

        public AsymmetricKeyPair GenerateKeyPair()
        {
            using AsymmetricKeyPair first = classical.GenerateKeyPair();
            using AsymmetricKeyPair? second = postQuantum?.GenerateKeyPair();
            using WireWriter publicKey = new();
            using WireWriter privateKey = new();

            publicKey.Raw(first.PublicKey);
            privateKey.Vector(first.PrivateKey);
            if (second != null)
            {
                publicKey.Raw(second.PublicKey);
                privateKey.Vector(second.PrivateKey);
            }

            return new AsymmetricKeyPair(publicKey.ToArray(), privateKey.ToArray());
        }

        public byte[] Sign(byte[] privateKey, string purpose, byte[] data)
        {
            byte[] message = BuildMessage(purpose, data);
            WireReader reader = new(privateKey);
            using WireWriter signature = new();

            signature.Raw(CheckSize(classical.Sign(reader.Vector(), message), classical.SignatureSize));
            if (postQuantum != null)
            {
                signature.Raw(CheckSize(postQuantum.Sign(reader.Vector(), message), postQuantum.SignatureSize));
            }

            reader.End();
            return signature.ToArray();
        }

        public bool Verify(byte[] publicKey, string purpose, byte[] data, byte[] signature)
        {
            if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
            {
                return false;
            }

            byte[] message = BuildMessage(purpose, data);
            WireReader keys = new(publicKey);
            WireReader signatures = new(signature);
            try
            {
                bool valid = classical.Verify(keys.Raw(classical.PublicKeySize), message, signatures.Raw(classical.SignatureSize));
                if (postQuantum != null)
                {
                    valid &= postQuantum.Verify(keys.Raw(postQuantum.PublicKeySize), message, signatures.Raw(postQuantum.SignatureSize));
                }

                return valid;
            }
            catch (CryptographicException)
            {
                return false;
            }
        }

        private byte[] BuildMessage(string purpose, byte[] data)
        {
            using WireWriter writer = new();
            return writer.Text("Lucinda-2.0 signature").Text(schemeName).Text(purpose).Vector(data).ToArray();
        }

        private static byte[] CheckSize(byte[] signature, int expected)
        {
            return signature.Length == expected
                ? signature
                : throw new CryptographicException("The provider returned a signature of unexpected size.");
        }
    }
}
#endif
