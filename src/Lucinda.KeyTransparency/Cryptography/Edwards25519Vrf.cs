// <copyright file="Edwards25519Vrf.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Utilities;
using System.Security.Cryptography;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>
    /// ECVRF-EDWARDS25519-SHA512-TAI
    /// </summary>
    /// <remarks>
    /// BouncyCastle does not offer arithmetic with points of edwards25519, but with those of the equivalent curve in the form of Weierstrass. This class converts
    /// the points with the maps of RFC 7748, section 4.1. Points whose order is not q are converted correctly as well, so that hostile ones are treated as the RFC demands.
    /// </remarks>
    internal sealed class Edwards25519Vrf : EllipticCurveVrf
    {
        private static readonly BigInteger P = BigInteger.Two.Pow(255).Subtract(BigInteger.ValueOf(19));
        private static readonly BigInteger Q = BigInteger.Two.Pow(252).Add(new BigInteger("27742317777372353535851937790883648493"));
        private static readonly FpCurve Curve = CreateCurve();
        private static readonly ECFieldElement One = Element(BigInteger.One);

        // d = -121665/121666, the curve parameter of edwards25519
        private static readonly ECFieldElement D = Element(121665).Negate().Divide(Element(121666));

        // A Montgomery coordinate u belongs to the Weierstrass coordinate u + 486662/3.
        private static readonly ECFieldElement Shift = Element(486662).Divide(Element(3));

        // The square root of -486664. Either of the two gives a valid map.
        private static readonly ECFieldElement Scale = Element(486664).Negate().Sqrt();

        private static readonly ECPoint B = DecodePoint([0x58, .. Enumerable.Repeat((byte)0x66, 31)])!;

        public static Edwards25519Vrf Instance { get; } = new();

        public override int PublicKeySize => 32;

        protected override byte SuiteString => 3;

        protected override ECPoint BasePoint => B;

        protected override BigInteger Order => Q;

        protected override byte[] Hash(byte[] data)
        {
            return SHA512.HashData(data);
        }

        protected override byte[] Encode(ECPoint point)
        {
            (BigInteger x, BigInteger y) = ToEdwards(point.Normalize());
            byte[] data = LittleEndian(y, 32);
            data[31] |= (byte)(x.TestBit(0) ? 0x80 : 0);
            return data;
        }

        protected override ECPoint? Decode(byte[] data)
        {
            return DecodePoint(data);
        }

        protected override ECPoint? InterpretHash(byte[] hash)
        {
            return DecodePoint(hash[..32]);
        }

        protected override ECPoint MultiplyByCofactor(ECPoint point)
        {
            return point.TimesPow2(3);
        }

        protected override byte[] EncodeInteger(BigInteger value, int size)
        {
            return LittleEndian(value, size);
        }

        protected override BigInteger DecodeInteger(byte[] data)
        {
            return FromLittleEndian(data);
        }

        /// <summary>RFC 8032, section 5.1.5. The result is reduced, which changes nothing for points of the order q.</summary>
        protected override BigInteger GetScalar(byte[] privateKey)
        {
            if (privateKey.Length != PrivateKeySize)
            {
                throw TransparencyException.Malformed("The private key of the verifiable random function is invalid.");
            }

            byte[] scalar = Hash(privateKey)[..32];
            scalar[0] &= 0xF8;
            scalar[31] = (byte)((scalar[31] & 0x7F) | 0x40);
            return FromLittleEndian(scalar).Mod(Order);
        }

        /// <summary>RFC 8032, section 5.1.6</summary>
        protected override BigInteger GenerateNonce(byte[] privateKey, byte[] encodedPoint)
        {
            return FromLittleEndian(Hash([.. Hash(privateKey)[32..], .. encodedPoint])).Mod(Order);
        }

        /// <summary>
        /// Creates the curve y^2 = x^3 + a x + b that is equivalent to Curve25519, which is y^2 = x^3 + A x^2 + x with A = 486662.
        /// </summary>
        private static FpCurve CreateCurve()
        {
            BigInteger montgomery = BigInteger.ValueOf(486662);
            BigInteger square = montgomery.Square();

            // a = (3 - A^2) / 3, b = (2 A^3 - 9 A) / 27
            BigInteger a = BigInteger.Three.Subtract(square).Multiply(BigInteger.Three.ModInverse(P)).Mod(P);
            BigInteger b = square.ShiftLeft(1).Subtract(BigInteger.ValueOf(9)).Multiply(montgomery).Multiply(BigInteger.ValueOf(27).ModInverse(P)).Mod(P);
            return new FpCurve(P, a, b, Q, BigInteger.Eight);
        }

        private static ECFieldElement Element(long value)
        {
            return Element(BigInteger.ValueOf(value));
        }

        private static ECFieldElement Element(BigInteger value)
        {
            return Curve.FromBigInteger(value);
        }

        private static byte[] LittleEndian(BigInteger value, int size)
        {
            byte[] data = BigIntegers.AsUnsignedByteArray(size, value);
            Array.Reverse(data);
            return data;
        }

        private static BigInteger FromLittleEndian(byte[] data)
        {
            byte[] reversed = [.. data];
            Array.Reverse(reversed);
            return new BigInteger(1, reversed);
        }

        /// <summary>RFC 8032, section 5.1.3</summary>
        private static ECPoint? DecodePoint(byte[] data)
        {
            if (data.Length != 32)
            {
                return null;
            }

            bool isOdd = (data[31] & 0x80) != 0;
            BigInteger number = FromLittleEndian([.. data[..31], (byte)(data[31] & 0x7F)]);
            if (number.CompareTo(P) >= 0)
            {
                return null;
            }

            // x^2 = (y^2 - 1) / (d y^2 + 1)
            ECFieldElement y = Element(number);
            ECFieldElement square = y.Square();
            ECFieldElement? x = square.Subtract(One).Divide(D.Multiply(square).Add(One)).Sqrt();
            if (x == null || (x.IsZero && isOdd))
            {
                return null;
            }

            if (x.TestBitZero() != isOdd)
            {
                x = x.Negate();
            }

            if (x.IsZero)
            {
                // (0, 1) is the neutral element, and (0, -1) has the order 2.
                return y.IsOne ? Curve.Infinity : Curve.CreatePoint(Shift.ToBigInteger(), BigInteger.Zero);
            }

            // u = (1 + y) / (1 - y), v = sqrt(-486664) u / x
            ECFieldElement u = One.Add(y).Divide(One.Subtract(y));
            ECFieldElement v = Scale.Multiply(u).Divide(x);
            return Curve.CreatePoint(u.Add(Shift).ToBigInteger(), v.ToBigInteger());
        }

        private static (BigInteger X, BigInteger Y) ToEdwards(ECPoint point)
        {
            if (point.IsInfinity)
            {
                return (BigInteger.Zero, BigInteger.One);
            }

            ECFieldElement u = point.AffineXCoord.Subtract(Shift);
            ECFieldElement v = point.AffineYCoord;
            return v.IsZero
                ? (BigInteger.Zero, P.Subtract(BigInteger.One))
                : (Scale.Multiply(u).Divide(v).ToBigInteger(), u.Subtract(One).Divide(u.Add(One)).ToBigInteger());
        }
    }
}
