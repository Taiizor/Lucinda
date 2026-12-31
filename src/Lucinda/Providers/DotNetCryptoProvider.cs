// <copyright file="DotNetCryptoProvider.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using System.Security.Cryptography;

namespace Lucinda.Providers
{
    /// <summary>
    /// Supplies the algorithms that .NET and the operating system implement.
    /// </summary>
    /// <remarks>
    /// P-384 and AES are available everywhere except in the browser. ML-KEM and ML-DSA need .NET 10 or later together with
    /// OpenSSL 3.5 or later on Linux, or a Windows version whose CNG supports them. Use
    /// <see cref="IsPostQuantumSupported"/> to find out, and the Lucinda.BouncyCastle package where it is missing.
    /// </remarks>
    public sealed class DotNetCryptoProvider : ICryptoProvider
    {
        private static readonly IKeyAgreement EcdhP384 = new NistKeyAgreement();
        private static readonly ISignatureScheme EcdsaP384 = new NistSignature();

        private DotNetCryptoProvider()
        {
        }

        /// <summary>Gets the only instance.</summary>
        public static DotNetCryptoProvider Instance { get; } = new();

        /// <summary>Gets a value indicating whether this platform implements ML-KEM and ML-DSA.</summary>
        public static bool IsPostQuantumSupported
        {
            get
            {
#if NET10_0_OR_GREATER
                return MLKem.IsSupported && MLDsa.IsSupported;
#else
                return false;
#endif
            }
        }

        /// <inheritdoc/>
        public string Name => ".NET";

        /// <inheritdoc/>
        public IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm)
        {
            return algorithm == KeyAgreementAlgorithm.EcdhP384 && !OperatingSystem.IsBrowser() ? EcdhP384 : null;
        }

        /// <inheritdoc/>
        public IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm)
        {
#if NET10_0_OR_GREATER
            if (MLKem.IsSupported)
            {
                return algorithm switch
                {
                    KeyEncapsulationAlgorithm.MLKem768 => new NativeMLKem(MLKemAlgorithm.MLKem768),
                    KeyEncapsulationAlgorithm.MLKem1024 => new NativeMLKem(MLKemAlgorithm.MLKem1024),
                    _ => null,
                };
            }
#endif
            return null;
        }

        /// <inheritdoc/>
        public ISignatureScheme? GetSignature(SignatureAlgorithm algorithm)
        {
            if (algorithm == SignatureAlgorithm.EcdsaP384)
            {
                return OperatingSystem.IsBrowser() ? null : EcdsaP384;
            }

#if NET10_0_OR_GREATER
            if (MLDsa.IsSupported)
            {
                return algorithm switch
                {
                    SignatureAlgorithm.MLDsa65 => new NativeMLDsa(MLDsaAlgorithm.MLDsa65),
                    SignatureAlgorithm.MLDsa87 => new NativeMLDsa(MLDsaAlgorithm.MLDsa87),
                    _ => null,
                };
            }
#endif
            return null;
        }

        /// <inheritdoc/>
        public IAesCbc? GetAesCbc()
        {
            return !OperatingSystem.IsBrowser() ? DotNetAesCbc.Instance : null;
        }

        /// <summary>Encodes and decodes P-384 public keys as uncompressed points.</summary>
        private static class P384Point
        {
            public const int CoordinateSize = 48;
            public const int EncodedSize = 1 + (2 * CoordinateSize);
            public const int KeySizeInBits = 384;

            public static byte[] Encode(ECParameters parameters)
            {
                byte[] encoded = new byte[EncodedSize];
                encoded[0] = 0x04;
                parameters.Q.X!.CopyTo(encoded, 1);
                parameters.Q.Y!.CopyTo(encoded, 1 + CoordinateSize);
                return encoded;
            }

            /// <summary>
            /// Imports a public key. This fails when the point is not on the curve, which rules out invalid-curve attacks.
            /// </summary>
            public static T Import<T>(byte[] encoded, Func<ECParameters, T> create)
            {
                ECParameters parameters = Decode(encoded);
                try
                {
                    return create(parameters);
                }
                catch (PlatformNotSupportedException ex) when (ex.InnerException is CryptographicException)
                {
                    // Windows reports an invalid point as if it did not know the curve.
                    throw new CryptographicException("The P-384 public key is not a point on the curve.", ex);
                }
            }

            private static ECParameters Decode(byte[] encoded)
            {
                if (encoded == null || encoded.Length != EncodedSize || encoded[0] != 0x04)
                {
                    throw new CryptographicException("The P-384 public key is not a valid uncompressed point.");
                }

                return new ECParameters
                {
                    Curve = ECCurve.NamedCurves.nistP384,
                    Q = new ECPoint
                    {
                        X = encoded[1..(1 + CoordinateSize)],
                        Y = encoded[(1 + CoordinateSize)..],
                    },
                };
            }
        }

        private static void ImportPrivateKey(AsymmetricAlgorithm algorithm, byte[] privateKey)
        {
            const string Message = "The private key is not a P-384 key.";
            try
            {
                algorithm.ImportPkcs8PrivateKey(privateKey, out _);
            }
            catch (PlatformNotSupportedException ex)
            {
                // The key names a curve that the platform does not know.
                throw new CryptographicException(Message, ex);
            }

            if (algorithm.KeySize != P384Point.KeySizeInBits)
            {
                throw new CryptographicException(Message);
            }
        }

        private sealed class NistKeyAgreement : IKeyAgreement
        {
            public int PublicKeySize => P384Point.EncodedSize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                using ECDiffieHellman ecdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP384);
                return new AsymmetricKeyPair(P384Point.Encode(ecdh.ExportParameters(false)), ecdh.ExportPkcs8PrivateKey());
            }

            public byte[] DeriveSharedSecret(byte[] privateKey, byte[] publicKey)
            {
                using ECDiffieHellman local = ECDiffieHellman.Create();
                ImportPrivateKey(local, privateKey);
                using ECDiffieHellman remote = P384Point.Import(publicKey, ECDiffieHellman.Create);
                using ECDiffieHellmanPublicKey remotePublicKey = remote.PublicKey;
                return local.DeriveKeyFromHash(remotePublicKey, HashAlgorithmName.SHA384);
            }
        }

        private sealed class NistSignature : ISignatureScheme
        {
            public int PublicKeySize => P384Point.EncodedSize;

            public int SignatureSize => 2 * P384Point.CoordinateSize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
                return new AsymmetricKeyPair(P384Point.Encode(ecdsa.ExportParameters(false)), ecdsa.ExportPkcs8PrivateKey());
            }

            public byte[] Sign(byte[] privateKey, byte[] message)
            {
                using ECDsa ecdsa = ECDsa.Create();
                ImportPrivateKey(ecdsa, privateKey);
                return ecdsa.SignData(message, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            public bool Verify(byte[] publicKey, byte[] message, byte[] signature)
            {
                using ECDsa ecdsa = P384Point.Import(publicKey, ECDsa.Create);
                return ecdsa.VerifyData(message, signature, HashAlgorithmName.SHA384, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
        }

#if NET10_0_OR_GREATER
        /// <summary>.NET reports a wrong size as an invalid argument, but callers expect a cryptographic error.</summary>
        private static byte[] RequireSize(byte[] value, int size)
        {
            return value?.Length == size ? value : throw new CryptographicException($"The value must have {size} bytes.");
        }

        private sealed class NativeMLKem(MLKemAlgorithm algorithm) : IKeyEncapsulation
        {
            public int EncapsulationKeySize => algorithm.EncapsulationKeySizeInBytes;

            public int CiphertextSize => algorithm.CiphertextSizeInBytes;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                using MLKem key = MLKem.GenerateKey(algorithm);
                return new AsymmetricKeyPair(key.ExportEncapsulationKey(), key.ExportPrivateSeed());
            }

            public void Encapsulate(byte[] encapsulationKey, out byte[] ciphertext, out byte[] sharedSecret)
            {
                using MLKem key = MLKem.ImportEncapsulationKey(algorithm, RequireSize(encapsulationKey, EncapsulationKeySize));
                key.Encapsulate(out ciphertext, out sharedSecret);
            }

            public byte[] Decapsulate(byte[] privateKey, byte[] ciphertext)
            {
                using MLKem key = MLKem.ImportPrivateSeed(algorithm, RequireSize(privateKey, algorithm.PrivateSeedSizeInBytes));
                return key.Decapsulate(RequireSize(ciphertext, CiphertextSize));
            }
        }

        private sealed class NativeMLDsa(MLDsaAlgorithm algorithm) : ISignatureScheme
        {
            public int PublicKeySize => algorithm.PublicKeySizeInBytes;

            public int SignatureSize => algorithm.SignatureSizeInBytes;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                using MLDsa key = MLDsa.GenerateKey(algorithm);
                return new AsymmetricKeyPair(key.ExportMLDsaPublicKey(), key.ExportMLDsaPrivateSeed());
            }

            public byte[] Sign(byte[] privateKey, byte[] message)
            {
                using MLDsa key = MLDsa.ImportMLDsaPrivateSeed(algorithm, RequireSize(privateKey, algorithm.PrivateSeedSizeInBytes));
                return key.SignData(message);
            }

            public bool Verify(byte[] publicKey, byte[] message, byte[] signature)
            {
                using MLDsa key = MLDsa.ImportMLDsaPublicKey(algorithm, RequireSize(publicKey, PublicKeySize));
                return key.VerifyData(message, RequireSize(signature, SignatureSize));
            }
        }
#endif
    }
}
#endif
