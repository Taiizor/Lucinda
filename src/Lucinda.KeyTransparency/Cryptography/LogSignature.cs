// <copyright file="LogSignature.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.KeyTransparency.Internal;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC.Multiplier;
using System.Security.Cryptography;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>The signatures of the log and of third parties.</summary>
    internal abstract class LogSignature
    {
        /// <summary>The size of a private key, which is random.</summary>
        public const int PrivateKeySize = 32;

        public abstract byte[] GetPublicKey(byte[] privateKey);

        public abstract byte[] Sign(byte[] privateKey, byte[] message);

        /// <summary>Tells whether something is a public key for this algorithm. A log with a wrong key of a third party could never answer a request.</summary>
        public abstract bool IsPublicKey(byte[] publicKey);

        /// <summary>Returns <c>false</c> for an invalid signature, and also for an invalid key.</summary>
        public abstract bool Verify(byte[] publicKey, byte[] message, byte[] signature);
    }

    /// <summary>ECDSA with P-256 and SHA-256. Public keys are uncompressed points, and signatures have 64 bytes.</summary>
    internal sealed class P256LogSignature : LogSignature
    {
        private const int CoordinateSize = 32;
        private static readonly X9ECParameters Curve = CustomNamedCurves.GetByName("P-256");
        private static readonly ECDomainParameters Domain = new(Curve);

        public static P256LogSignature Instance { get; } = new();

        public override byte[] GetPublicKey(byte[] privateKey)
        {
            return new FixedPointCombMultiplier().Multiply(Curve.G, GetScalar(privateKey)).Normalize().GetEncoded(compressed: false);
        }

        public override byte[] Sign(byte[] privateKey, byte[] message)
        {
            BigInteger scalar = GetScalar(privateKey);
            if (OperatingSystem.IsBrowser())
            {
                // .NET has no elliptic curves there.
                DsaDigestSigner signer = CreateSigner();
                signer.Init(true, new ECPrivateKeyParameters(scalar, Domain));
                signer.BlockUpdate(message, 0, message.Length);
                return signer.GenerateSignature();
            }

            byte[] publicKey = GetPublicKey(privateKey);
            using ECDsa ecdsa = ECDsa.Create(new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                D = privateKey,
                Q = ToCoordinates(publicKey),
            });
            return ecdsa.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public override bool IsPublicKey(byte[] publicKey)
        {
            try
            {
                return publicKey.Length == 1 + (2 * CoordinateSize) && publicKey[0] == 4 && !Curve.Curve.DecodePoint(publicKey).IsInfinity;
            }
            catch (ArgumentException)
            {
                return false;
            }
        }

        public override bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            if (publicKey.Length != 1 + (2 * CoordinateSize) || publicKey[0] != 4 || signature.Length != 2 * CoordinateSize)
            {
                return false;
            }

            try
            {
                if (OperatingSystem.IsBrowser())
                {
                    DsaDigestSigner signer = CreateSigner();
                    signer.Init(false, new ECPublicKeyParameters(Curve.Curve.DecodePoint(publicKey), Domain));
                    signer.BlockUpdate(message, 0, message.Length);
                    return signer.VerifySignature(signature);
                }

                using ECDsa ecdsa = ECDsa.Create(new ECParameters { Curve = ECCurve.NamedCurves.nistP256, Q = ToCoordinates(publicKey) });
                return ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (Exception ex) when (ex is ArgumentException or CryptographicException)
            {
                // The point is not on the curve.
                return false;
            }
        }

        private static DsaDigestSigner CreateSigner()
        {
            return new DsaDigestSigner(new ECDsaSigner(new HMacDsaKCalculator(new Sha256Digest())), new Sha256Digest(), PlainDsaEncoding.Instance);
        }

        private static ECPoint ToCoordinates(byte[] publicKey)
        {
            return new ECPoint
            {
                X = publicKey[1..(1 + CoordinateSize)],
                Y = publicKey[(1 + CoordinateSize)..],
            };
        }

        private static BigInteger GetScalar(byte[] privateKey)
        {
            BigInteger scalar = new(1, privateKey);
            return privateKey.Length == PrivateKeySize && scalar.SignValue > 0 && scalar.CompareTo(Curve.N) < 0
                ? scalar
                : throw TransparencyException.Malformed("The private signing key is invalid.");
        }
    }

    /// <summary>Ed25519 with the encodings of RFC 8032.</summary>
    internal sealed class Ed25519LogSignature : LogSignature
    {
        private static readonly BouncyCastleEd25519 Ed25519 = new();

        public static Ed25519LogSignature Instance { get; } = new();

        public override byte[] GetPublicKey(byte[] privateKey)
        {
            return Unwrap(Ed25519.GetPublicKey(privateKey));
        }

        public override byte[] Sign(byte[] privateKey, byte[] message)
        {
            return Unwrap(Ed25519.Sign(privateKey, message));
        }

        public override bool IsPublicKey(byte[] publicKey)
        {
            try
            {
                Edwards25519Vrf.Instance.ValidatePublicKey(publicKey);
                return true;
            }
            catch (TransparencyException)
            {
                return false;
            }
        }

        public override bool Verify(byte[] publicKey, byte[] message, byte[] signature)
        {
            return Ed25519.Verify(publicKey, message, signature).GetValueOrDefault(false);
        }

        private static byte[] Unwrap(CryptoResult<byte[]> result)
        {
            return result.IsSuccess ? result.Value : throw TransparencyException.Malformed("The private signing key is invalid.");
        }
    }
}
