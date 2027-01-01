// <copyright file="P256Vrf.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Utilities;
using System.Security.Cryptography;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>ECVRF-P256-SHA256-TAI</summary>
    internal sealed class P256Vrf : EllipticCurveVrf
    {
        private static readonly X9ECParameters Curve = CustomNamedCurves.GetByName("P-256");

        public static P256Vrf Instance { get; } = new();

        public override int PublicKeySize => 33;

        protected override byte SuiteString => 1;

        protected override ECPoint BasePoint => Curve.G;

        protected override BigInteger Order => Curve.N;

        protected override byte[] Hash(byte[] data)
        {
            return SHA256.HashData(data);
        }

        protected override byte[] Encode(ECPoint point)
        {
            return point.GetEncoded(compressed: true);
        }

        protected override ECPoint? Decode(byte[] data)
        {
            if (data.Length != PublicKeySize || data[0] is not (2 or 3))
            {
                return null;
            }

            try
            {
                return Curve.Curve.DecodePoint(data);
            }
            catch (ArgumentException)
            {
                // The coordinate is too large, or there is no such point.
                return null;
            }
        }

        protected override ECPoint? InterpretHash(byte[] hash)
        {
            return Decode([2, .. hash]);
        }

        protected override ECPoint MultiplyByCofactor(ECPoint point)
        {
            return point;
        }

        protected override byte[] EncodeInteger(BigInteger value, int size)
        {
            return BigIntegers.AsUnsignedByteArray(size, value);
        }

        protected override BigInteger DecodeInteger(byte[] data)
        {
            return new BigInteger(1, data);
        }

        protected override BigInteger GetScalar(byte[] privateKey)
        {
            BigInteger scalar = new(1, privateKey);
            return privateKey.Length == PrivateKeySize && scalar.SignValue > 0 && scalar.CompareTo(Order) < 0
                ? scalar
                : throw TransparencyException.Malformed("The private key of the verifiable random function is invalid.");
        }

        /// <summary>RFC 6979</summary>
        protected override BigInteger GenerateNonce(byte[] privateKey, byte[] encodedPoint)
        {
            HMacDsaKCalculator calculator = new(new Sha256Digest());
            calculator.Init(Order, GetScalar(privateKey), Hash(encodedPoint));
            return calculator.NextK();
        }
    }
}
