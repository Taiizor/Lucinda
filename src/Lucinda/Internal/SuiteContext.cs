// <copyright file="SuiteContext.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Providers;

namespace Lucinda.Internal
{
    /// <summary>
    /// A <see cref="CipherSuite"/> together with the implementations of its algorithms.
    /// </summary>
    internal sealed class SuiteContext
    {
        /// <summary>The version of the message formats and of the protocol.</summary>
        public const byte FormatVersion = 2;

        private SuiteContext(
            CipherSuite id,
            AuthenticatedCipher cipher,
            IKeyAgreement agreement,
            IKeyEncapsulation? kem,
            int kemChunkSize,
            ISignatureScheme classicalSignature,
            ISignatureScheme? postQuantumSignature)
        {
            Id = id;
            Name = GetName(id);
            Cipher = cipher;
            Agreement = agreement;
            Kem = kem;
            KemChunkSize = kemChunkSize;
            Signer = new HybridSigner(Name, classicalSignature, postQuantumSignature);
            ClassicalSigner = new HybridSigner(Name + "/classical-signature", classicalSignature, null);
        }

        public CipherSuite Id { get; }

        /// <summary>Gets the name that goes into key derivations and signatures.</summary>
        public string Name { get; }

        /// <summary>Gets the authenticated encryption, which is the same in every suite.</summary>
        public AuthenticatedCipher Cipher { get; }

        public IKeyAgreement Agreement { get; }

        /// <summary>Gets the KEM, or <c>null</c> for the classical suite.</summary>
        public IKeyEncapsulation? Kem { get; }

        /// <summary>
        /// Gets the number of bytes of a KEM key or ciphertext that each message carries. The value fills the last AES block of the
        /// encrypted header, so a smaller one would not make messages smaller.
        /// </summary>
        public int KemChunkSize { get; }

        /// <summary>Gets the signer with every signature algorithm of the suite.</summary>
        public HybridSigner Signer { get; }

        /// <summary>Gets a signer that only uses the classical signature algorithm of the suite.</summary>
        public HybridSigner ClassicalSigner { get; }

        public static SuiteContext Create(CipherSuite suite, ICryptoProvider? provider)
        {
            return suite switch
            {
                CipherSuite.P384MLKem1024 => new SuiteContext(
                    suite,
                    FindCipher(provider),
                    FindAgreement(provider, KeyAgreementAlgorithm.EcdhP384),
                    FindKem(provider, KeyEncapsulationAlgorithm.MLKem1024),
                    112,
                    FindSignature(provider, SignatureAlgorithm.EcdsaP384),
                    FindSignature(provider, SignatureAlgorithm.MLDsa87)),
                CipherSuite.X25519MLKem768 => new SuiteContext(
                    suite,
                    FindCipher(provider),
                    FindAgreement(provider, KeyAgreementAlgorithm.X25519),
                    FindKem(provider, KeyEncapsulationAlgorithm.MLKem768),
                    72,
                    FindSignature(provider, SignatureAlgorithm.Ed25519),
                    FindSignature(provider, SignatureAlgorithm.MLDsa65)),
                CipherSuite.ClassicalP384 => new SuiteContext(
                    suite,
                    FindCipher(provider),
                    FindAgreement(provider, KeyAgreementAlgorithm.EcdhP384),
                    null,
                    0,
                    FindSignature(provider, SignatureAlgorithm.EcdsaP384),
                    null),
                _ => throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"Unknown cipher suite: {suite}."),
            };
        }

        /// <summary>Gets the authenticated encryption without a suite, for data that does not show its suite yet.</summary>
        public static AuthenticatedCipher FindCipher(ICryptoProvider? provider)
        {
            return new AuthenticatedCipher(
                provider?.GetAesCbc()
                ?? DotNetCryptoProvider.Instance.GetAesCbc()
                ?? throw Unavailable("AES"));
        }

        /// <summary>Builds the domain separation label of a key derivation.</summary>
        public string Label(string purpose)
        {
            return Label(Name, purpose);
        }

        /// <summary>Builds the same label without a provider.</summary>
        public static string Label(CipherSuite suite, string purpose)
        {
            return Label(GetName(suite), purpose);
        }

        /// <summary>Computes a Diffie-Hellman shared secret and rejects the all-zero output of low-order points.</summary>
        public byte[] DiffieHellman(byte[] privateKey, byte[] publicKey)
        {
            byte[] secret = Agreement.DeriveSharedSecret(privateKey, publicKey);
            int combined = 0;
            foreach (byte b in secret)
            {
                combined |= b;
            }

            return combined != 0
                ? secret
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The public key has a low order.");
        }

        /// <summary>Reads the version and suite that start every serialized structure, and checks them.</summary>
        public void ReadHeader(WireReader reader)
        {
            CipherSuite found = ReadSuite(reader);
            if (found != Id)
            {
                throw new ProtocolException(
                    CryptoErrorCode.InvalidFormat,
                    $"The data uses the cipher suite {found}, but {Id} is configured.");
            }
        }

        public void WriteHeader(WireWriter writer)
        {
            writer.Byte(FormatVersion).UInt16((ushort)Id);
        }

        public static CipherSuite ReadSuite(WireReader reader)
        {
            byte version = reader.Byte();
            return version == FormatVersion
                ? (CipherSuite)reader.UInt16()
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, $"Unsupported format version: {version}.");
        }

        private static string Label(string name, string purpose)
        {
            return $"Lucinda-2.0/{name}/SHA-512/{purpose}";
        }

        private static string GetName(CipherSuite suite)
        {
            return suite switch
            {
                CipherSuite.P384MLKem1024 => "P384+ML-KEM-1024+ML-DSA-87",
                CipherSuite.X25519MLKem768 => "X25519+ML-KEM-768+ML-DSA-65",
                _ => "P384",
            };
        }

        private static IKeyAgreement FindAgreement(ICryptoProvider? provider, KeyAgreementAlgorithm algorithm)
        {
            return provider?.GetKeyAgreement(algorithm)
                ?? DotNetCryptoProvider.Instance.GetKeyAgreement(algorithm)
                ?? throw Unavailable(algorithm.ToString());
        }

        private static IKeyEncapsulation FindKem(ICryptoProvider? provider, KeyEncapsulationAlgorithm algorithm)
        {
            return provider?.GetKeyEncapsulation(algorithm)
                ?? DotNetCryptoProvider.Instance.GetKeyEncapsulation(algorithm)
                ?? throw Unavailable(algorithm.ToString());
        }

        private static ISignatureScheme FindSignature(ICryptoProvider? provider, SignatureAlgorithm algorithm)
        {
            return provider?.GetSignature(algorithm)
                ?? DotNetCryptoProvider.Instance.GetSignature(algorithm)
                ?? throw Unavailable(algorithm.ToString());
        }

        private static ProtocolException Unavailable(string algorithm)
        {
            return new ProtocolException(
                CryptoErrorCode.AlgorithmUnavailable,
                $"{algorithm} is not available on this platform. Set CryptoProvider to a provider that supplies it, " +
                "for example BouncyCastleCryptoProvider.Instance from the Lucinda.BouncyCastle package.");
        }
    }
}
#endif
