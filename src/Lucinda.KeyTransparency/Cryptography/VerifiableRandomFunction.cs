// <copyright file="VerifiableRandomFunction.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.KeyTransparency.Internal;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>
    /// ECVRF of RFC 9381 with try-and-increment. Only the owner of the private key can compute the output for an input, and everybody can verify it. The log uses it to
    /// turn names into positions of its tree, so that the tree does not reveal which names exist.
    /// </summary>
    internal abstract class VerifiableRandomFunction
    {
        protected const int ChallengeSize = 16;

        /// <summary>The size of a private key, which is random.</summary>
        public const int PrivateKeySize = 32;

        public abstract int PublicKeySize { get; }

        public abstract int ProofSize { get; }

        /// <summary>Derives the public key. This fails for the few private keys that the curve does not allow.</summary>
        public abstract byte[] GetPublicKey(byte[] privateKey);

        /// <summary>Checks a public key, so that a server cannot choose one with which several outputs are valid.</summary>
        public abstract void ValidatePublicKey(byte[] publicKey);

        public abstract byte[] Prove(byte[] privateKey, byte[] input);

        /// <summary>Returns the output that belongs to a proof, which must be the own one.</summary>
        public abstract byte[] GetOutput(byte[] proof);

        /// <summary>Returns the output for an input.</summary>
        /// <exception cref="TransparencyException">The proof is invalid.</exception>
        public abstract byte[] Verify(byte[] publicKey, byte[] input, byte[] proof);

        protected static TransparencyException InvalidProof()
        {
            return TransparencyException.Invalid("The proof of a verifiable random function is invalid.");
        }
    }
}
