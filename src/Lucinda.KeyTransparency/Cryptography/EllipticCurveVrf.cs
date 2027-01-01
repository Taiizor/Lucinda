// <copyright file="EllipticCurveVrf.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;
using Lucinda.Utilities;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>The steps of RFC 9381, section 5, that do not depend on the curve. The names of the variables are those of the RFC.</summary>
    internal abstract class EllipticCurveVrf : VerifiableRandomFunction
    {
        public sealed override int ProofSize => PublicKeySize + ChallengeSize + ScalarSize;

        protected const int ScalarSize = 32;

        protected abstract byte SuiteString { get; }

        /// <summary>Gets the base point B.</summary>
        protected abstract ECPoint BasePoint { get; }

        /// <summary>Gets the order q of the base point.</summary>
        protected abstract BigInteger Order { get; }

        protected abstract byte[] Hash(byte[] data);

        protected abstract byte[] Encode(ECPoint point);

        /// <summary>Returns <c>null</c> when the data is not the encoding of a point on the curve.</summary>
        protected abstract ECPoint? Decode(byte[] data);

        /// <summary>Returns <c>null</c> when a hash does not lead to a point.</summary>
        protected abstract ECPoint? InterpretHash(byte[] hash);

        protected abstract ECPoint MultiplyByCofactor(ECPoint point);

        protected abstract byte[] EncodeInteger(BigInteger value, int size);

        protected abstract BigInteger DecodeInteger(byte[] data);

        /// <summary>Gets the secret scalar x.</summary>
        protected abstract BigInteger GetScalar(byte[] privateKey);

        protected abstract BigInteger GenerateNonce(byte[] privateKey, byte[] encodedPoint);

        public sealed override byte[] GetPublicKey(byte[] privateKey)
        {
            return Encode(MultiplySecret(BasePoint, GetScalar(privateKey)));
        }

        public sealed override void ValidatePublicKey(byte[] publicKey)
        {
            DecodePublicKey(publicKey);
        }

        public sealed override byte[] Prove(byte[] privateKey, byte[] input)
        {
            BigInteger x = GetScalar(privateKey);
            ECPoint y = MultiplySecret(BasePoint, x);
            ECPoint h = EncodeToCurve(Encode(y), input);
            ECPoint gamma = MultiplySecret(h, x);
            BigInteger k = GenerateNonce(privateKey, Encode(h));
            byte[] challenge = GenerateChallenge(y, h, gamma, MultiplySecret(BasePoint, k), MultiplySecret(h, k));
            BigInteger s = k.Add(DecodeInteger(challenge).Multiply(x)).Mod(Order);
            return [.. Encode(gamma), .. challenge, .. EncodeInteger(s, ScalarSize)];
        }

        public sealed override byte[] Verify(byte[] publicKey, byte[] input, byte[] proof)
        {
            ECPoint y = DecodePublicKey(publicKey);
            if (proof.Length != ProofSize)
            {
                throw InvalidProof();
            }

            ECPoint gamma = Decode(proof[..PublicKeySize]) ?? throw InvalidProof();
            byte[] challenge = proof[PublicKeySize..(PublicKeySize + ChallengeSize)];
            BigInteger c = DecodeInteger(challenge);
            BigInteger s = DecodeInteger(proof[(PublicKeySize + ChallengeSize)..]);
            if (s.CompareTo(Order) >= 0)
            {
                throw InvalidProof();
            }

            // The points are negated instead of the scalar, because a hostile point may have another order than q.
            ECPoint h = EncodeToCurve(publicKey, input);
            ECPoint u = ECAlgorithms.SumOfTwoMultiplies(BasePoint, s, y.Negate(), c);
            ECPoint v = ECAlgorithms.SumOfTwoMultiplies(h, s, gamma.Negate(), c);
            return CryptoHelpers.ConstantTimeEquals(challenge, GenerateChallenge(y, h, gamma, u, v))
                ? GetOutput(gamma)
                : throw InvalidProof();
        }

        public sealed override byte[] GetOutput(byte[] proof)
        {
            return GetOutput(Decode(proof[..PublicKeySize]) ?? throw InvalidProof());
        }

        /// <summary>Multiplies with a secret number in a fixed sequence of steps.</summary>
        private static ECPoint MultiplySecret(ECPoint point, BigInteger scalar)
        {
            return new FixedPointCombMultiplier().Multiply(point, scalar).Normalize();
        }

        /// <summary>ECVRF_proof_to_hash</summary>
        private byte[] GetOutput(ECPoint gamma)
        {
            return Hash([SuiteString, 3, .. Encode(MultiplyByCofactor(gamma)), 0]);
        }

        private ECPoint DecodePublicKey(byte[] publicKey)
        {
            ECPoint? y = publicKey.Length == PublicKeySize ? Decode(publicKey) : null;
            return y != null && !MultiplyByCofactor(y).IsInfinity
                ? y
                : throw TransparencyException.Malformed("The public key of the verifiable random function is invalid.");
        }

        /// <summary>ECVRF_encode_to_curve_try_and_increment</summary>
        private ECPoint EncodeToCurve(byte[] salt, byte[] input)
        {
            for (int counter = 0; counter <= byte.MaxValue; counter++)
            {
                ECPoint? point = InterpretHash(Hash([SuiteString, 1, .. salt, .. input, (byte)counter, 0]));
                if (point != null)
                {
                    point = MultiplyByCofactor(point).Normalize();
                    if (!point.IsInfinity)
                    {
                        return point;
                    }
                }
            }

            // This happens once in 2^256 inputs.
            throw InvalidProof();
        }

        private byte[] GenerateChallenge(params ECPoint[] points)
        {
            return Hash([SuiteString, 2, .. points.SelectMany(point => Encode(point.Normalize())), 0])[..ChallengeSize];
        }
    }
}
