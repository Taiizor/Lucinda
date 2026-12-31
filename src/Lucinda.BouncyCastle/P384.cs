// <copyright file="P384.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Providers;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using System.Security.Cryptography;

namespace Lucinda.BouncyCastle
{
    /// <summary>
    /// ECDH and ECDSA with P-384 for platforms where .NET does not have them, which is the browser. Keys, shared secrets and
    /// signatures are the same as those of <see cref="DotNetCryptoProvider"/>.
    /// </summary>
    internal static class P384
    {
        private const int CoordinateSize = 48;
        private const int EncodedPointSize = 1 + (2 * CoordinateSize);

        private static readonly ECDomainParameters Domain = ECNamedDomainParameters.LookupOid(SecObjectIdentifiers.SecP384r1);

        public static IKeyAgreement Agreement { get; } = new Ecdh();

        public static ISignatureScheme Signature { get; } = new Ecdsa();

        /// <summary>Generates an uncompressed point and a private key in PKCS #8.</summary>
        private static AsymmetricKeyPair GenerateKeyPair()
        {
            ECKeyPairGenerator generator = new();
            generator.Init(new ECKeyGenerationParameters(Domain, Primitives.Random));
            AsymmetricCipherKeyPair pair = generator.GenerateKeyPair();
            return new AsymmetricKeyPair(
                ((ECPublicKeyParameters)pair.Public).Q.GetEncoded(compressed: false),
                PrivateKeyInfoFactory.CreatePrivateKeyInfo(pair.Private).GetDerEncoded());
        }

        private static ECPrivateKeyParameters PrivateKey(byte[] key)
        {
            const string Message = "The private key is not a P-384 key.";
            AsymmetricKeyParameter parsed;
            try
            {
                parsed = PrivateKeyFactory.CreateKey(key);
            }
            catch (Exception ex)
            {
                // The parser reports damaged keys with many kinds of exceptions.
                throw new CryptographicException(Message, ex);
            }

            return parsed is ECPrivateKeyParameters privateKey && privateKey.Parameters.Curve.Equals(Domain.Curve)
                ? privateKey
                : throw new CryptographicException(Message);
        }

        /// <summary>Reads a public key. This fails when the point is not on the curve, which rules out invalid-curve attacks.</summary>
        private static ECPublicKeyParameters PublicKey(byte[] key)
        {
            return key?.Length == EncodedPointSize && key[0] == 0x04
                ? new ECPublicKeyParameters(Domain.Curve.DecodePoint(key), Domain)
                : throw new CryptographicException("The P-384 public key is not a valid uncompressed point.");
        }

        private sealed class Ecdh : IKeyAgreement
        {
            public int PublicKeySize => EncodedPointSize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                return P384.GenerateKeyPair();
            }

            public byte[] DeriveSharedSecret(byte[] privateKey, byte[] publicKey)
            {
                // BouncyCastle's own ECDH picks a multiplication whose steps depend on the private key. The steps of this one do not.
                return Primitives.Run(() =>
                {
                    byte[] secret = new FixedPointCombMultiplier()
                        .Multiply(PublicKey(publicKey).Q, PrivateKey(privateKey).D)
                        .Normalize().AffineXCoord.GetEncoded();
                    try
                    {
                        return SHA384.HashData(secret);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(secret);
                    }
                });
            }
        }

        private sealed class Ecdsa : ISignatureScheme
        {
            public int PublicKeySize => EncodedPointSize;

            public int SignatureSize => 2 * CoordinateSize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                return P384.GenerateKeyPair();
            }

            public byte[] Sign(byte[] privateKey, byte[] message)
            {
                return Primitives.Run(() => Primitives.Sign(
                    CreateSigner(), new ParametersWithRandom(PrivateKey(privateKey), Primitives.Random), message));
            }

            public bool Verify(byte[] publicKey, byte[] message, byte[] signature)
            {
                return Primitives.Run(() => Primitives.Verify(CreateSigner(), PublicKey(publicKey), message, signature));
            }

            private static DsaDigestSigner CreateSigner()
            {
                return new DsaDigestSigner(new ECDsaSigner(), new Sha384Digest(), PlainDsaEncoding.Instance);
            }
        }
    }
}
