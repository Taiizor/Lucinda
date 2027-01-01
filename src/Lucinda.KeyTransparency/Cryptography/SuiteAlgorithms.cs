// <copyright file="SuiteAlgorithms.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Security.Cryptography;

namespace Lucinda.KeyTransparency.Cryptography
{
    /// <summary>The algorithms and parameters of section 17.1.</summary>
    internal sealed class SuiteAlgorithms
    {
        /// <summary>The size of a hash, and of an output of the verifiable random function. The output of edwards25519 is truncated to it.</summary>
        public const int HashSize = 32;

        /// <summary>The size of the opening of a commitment (Nc).</summary>
        public const int OpeningSize = 16;

        private static readonly byte[] CommitmentKey = Convert.FromHexString("d821f8790d97709796b4d7903357c3f5");

        private SuiteAlgorithms(TransparencyCipherSuite suite, VerifiableRandomFunction vrf, LogSignature signature)
        {
            Suite = suite;
            Vrf = vrf;
            Signature = signature;
        }

        public TransparencyCipherSuite Suite { get; }

        public VerifiableRandomFunction Vrf { get; }

        public LogSignature Signature { get; }

        /// <summary>Returns <c>null</c> for an unknown suite.</summary>
        public static SuiteAlgorithms? Get(TransparencyCipherSuite suite)
        {
            return suite switch
            {
                TransparencyCipherSuite.P256 => new SuiteAlgorithms(suite, P256Vrf.Instance, P256LogSignature.Instance),
                TransparencyCipherSuite.Ed25519 => new SuiteAlgorithms(suite, Edwards25519Vrf.Instance, Ed25519LogSignature.Instance),
                _ => null,
            };
        }

        /// <summary>Evaluates the function for the owner of the private key. Returns the proof and the output.</summary>
        public (byte[] Proof, byte[] Output) Evaluate(byte[] privateKey, byte[] input)
        {
            byte[] proof = Vrf.Prove(privateKey, input);
            return (proof, Vrf.GetOutput(proof)[..HashSize]);
        }

        /// <summary>Returns the output for an input.</summary>
        /// <exception cref="Internal.TransparencyException">The proof is invalid.</exception>
        public byte[] VerifyOutput(byte[] publicKey, byte[] input, byte[] proof)
        {
            return Vrf.Verify(publicKey, input, proof)[..HashSize];
        }

        /// <summary>Generates keys for signatures.</summary>
        public static AsymmetricKeyPair GenerateSignatureKeyPair(TransparencyCipherSuite suite)
        {
            LogSignature signature = Get(suite)?.Signature ?? throw new Internal.TransparencyException(CryptoErrorCode.InvalidArgument, "The cipher suite is unknown.");
            byte[] privateKey = GeneratePrivateKey(signature.GetPublicKey);
            return new AsymmetricKeyPair(signature.GetPublicKey(privateKey), privateKey);
        }

        /// <summary>Generates a private key that the function accepts.</summary>
        public static byte[] GeneratePrivateKey(Func<byte[], byte[]> getPublicKey)
        {
            while (true)
            {
                byte[] privateKey = RandomNumberGenerator.GetBytes(HashSize);
                try
                {
                    getPublicKey(privateKey);
                    return privateKey;
                }
                catch (Internal.TransparencyException)
                {
                    // P-256 does not allow one key in 2^32.
                }
            }
        }

        public static byte[] Hash(params byte[][] parts)
        {
            return SHA256.HashData(parts.Length == 1 ? parts[0] : [.. parts.SelectMany(part => part)]);
        }

        /// <summary>Computes the commitment to a value, section 11.6.</summary>
        public static byte[] Commit(byte[] commitmentValue)
        {
            return HMACSHA256.HashData(CommitmentKey, commitmentValue);
        }
    }
}
