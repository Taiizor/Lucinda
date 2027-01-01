// <copyright file="BouncyCastleCryptoProvider.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Providers;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Lucinda.BouncyCastle
{
    /// <summary>
    /// Supplies ML-KEM, ML-DSA, X25519 and Ed25519 from BouncyCastle.
    /// </summary>
    /// <remarks>
    /// P-384 and AES come from .NET, because the implementations of the operating system are faster and better protected against side
    /// channels. Only the browser has none, so there they come from BouncyCastle too.
    /// </remarks>
    public sealed class BouncyCastleCryptoProvider : ICryptoProvider
    {
        private static readonly IKeyAgreement X25519 = new X25519Agreement();
        private static readonly ISignatureScheme Ed25519 = new Ed25519Signature();
        private static readonly IKeyEncapsulation MLKem768 = new MLKem(MLKemParameters.ml_kem_768);
        private static readonly IKeyEncapsulation MLKem1024 = new MLKem(MLKemParameters.ml_kem_1024);
        private static readonly ISignatureScheme MLDsa65 = new MLDsa(MLDsaParameters.ml_dsa_65);
        private static readonly ISignatureScheme MLDsa87 = new MLDsa(MLDsaParameters.ml_dsa_87);

        private BouncyCastleCryptoProvider()
        {
        }

        /// <summary>Gets the only instance.</summary>
        public static BouncyCastleCryptoProvider Instance { get; } = new();

        /// <inheritdoc/>
        public string Name => "BouncyCastle";

        /// <inheritdoc/>
        public IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm)
        {
            return algorithm switch
            {
                KeyAgreementAlgorithm.X25519 => X25519,
                KeyAgreementAlgorithm.EcdhP384 when OperatingSystem.IsBrowser() => P384.Agreement,
                _ => null,
            };
        }

        /// <inheritdoc/>
        public IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm)
        {
            return algorithm switch
            {
                KeyEncapsulationAlgorithm.MLKem768 => MLKem768,
                KeyEncapsulationAlgorithm.MLKem1024 => MLKem1024,
                _ => null,
            };
        }

        /// <inheritdoc/>
        public ISignatureScheme? GetSignature(SignatureAlgorithm algorithm)
        {
            return algorithm switch
            {
                SignatureAlgorithm.Ed25519 => Ed25519,
                SignatureAlgorithm.EcdsaP384 when OperatingSystem.IsBrowser() => P384.Signature,
                SignatureAlgorithm.MLDsa65 => MLDsa65,
                SignatureAlgorithm.MLDsa87 => MLDsa87,
                _ => null,
            };
        }

        /// <inheritdoc/>
        public IAesCbc? GetAesCbc()
        {
            return OperatingSystem.IsBrowser() ? AesCbc.Instance : null;
        }

        private sealed class X25519Agreement : IKeyAgreement
        {
            public int PublicKeySize => X25519PublicKeyParameters.KeySize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                X25519PrivateKeyParameters key = new(Primitives.Random);
                return new AsymmetricKeyPair(key.GeneratePublicKey().GetEncoded(), key.GetEncoded());
            }

            public byte[] DeriveSharedSecret(byte[] privateKey, byte[] publicKey)
            {
                return Primitives.Run(() =>
                {
                    byte[] secret = new byte[X25519PrivateKeyParameters.SecretSize];
                    Primitives.X25519PrivateKey(privateKey).GenerateSecret(Primitives.X25519PublicKey(publicKey), secret, 0);
                    return secret;
                });
            }
        }

        private sealed class Ed25519Signature : ISignatureScheme
        {
            public int PublicKeySize => Ed25519PublicKeyParameters.KeySize;

            public int SignatureSize => Ed25519PrivateKeyParameters.SignatureSize;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                Ed25519PrivateKeyParameters key = new(Primitives.Random);
                return new AsymmetricKeyPair(key.GeneratePublicKey().GetEncoded(), key.GetEncoded());
            }

            public byte[] Sign(byte[] privateKey, byte[] message)
            {
                return Primitives.Run(() => Primitives.Sign(new Ed25519Signer(), Primitives.Ed25519PrivateKey(privateKey), message));
            }

            public bool Verify(byte[] publicKey, byte[] message, byte[] signature)
            {
                return Primitives.Run(() => Primitives.Verify(new Ed25519Signer(), Primitives.Ed25519PublicKey(publicKey), message, signature));
            }
        }

        private sealed class MLKem(MLKemParameters parameters) : IKeyEncapsulation
        {
            public int EncapsulationKeySize => parameters == MLKemParameters.ml_kem_768 ? 1184 : 1568;

            public int CiphertextSize => parameters == MLKemParameters.ml_kem_768 ? 1088 : 1568;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                MLKemKeyPairGenerator generator = new();
                generator.Init(new MLKemKeyGenerationParameters(Primitives.Random, parameters));
                AsymmetricCipherKeyPair pair = generator.GenerateKeyPair();
                return new AsymmetricKeyPair(
                    ((MLKemPublicKeyParameters)pair.Public).GetEncoded(),
                    ((MLKemPrivateKeyParameters)pair.Private).GetSeed());
            }

            public void Encapsulate(byte[] encapsulationKey, out byte[] ciphertext, out byte[] sharedSecret)
            {
                (ciphertext, sharedSecret) = Primitives.Run(() =>
                {
                    MLKemEncapsulator encapsulator = new(parameters);
                    encapsulator.Init(new ParametersWithRandom(MLKemPublicKeyParameters.FromEncoding(parameters, encapsulationKey), Primitives.Random));
                    byte[] encapsulated = new byte[encapsulator.EncapsulationLength];
                    byte[] secret = new byte[encapsulator.SecretLength];
                    encapsulator.Encapsulate(encapsulated, 0, encapsulated.Length, secret, 0, secret.Length);
                    return (encapsulated, secret);
                });
            }

            public byte[] Decapsulate(byte[] privateKey, byte[] ciphertext)
            {
                return Primitives.Run(() =>
                {
                    MLKemDecapsulator decapsulator = new(parameters);
                    decapsulator.Init(MLKemPrivateKeyParameters.FromSeed(parameters, privateKey));
                    byte[] secret = new byte[decapsulator.SecretLength];
                    decapsulator.Decapsulate(ciphertext, 0, ciphertext.Length, secret, 0, secret.Length);
                    return secret;
                });
            }
        }

        private sealed class MLDsa(MLDsaParameters parameters) : ISignatureScheme
        {
            public int PublicKeySize => parameters == MLDsaParameters.ml_dsa_65 ? 1952 : 2592;

            public int SignatureSize => parameters == MLDsaParameters.ml_dsa_65 ? 3309 : 4627;

            public AsymmetricKeyPair GenerateKeyPair()
            {
                MLDsaKeyPairGenerator generator = new();
                generator.Init(new MLDsaKeyGenerationParameters(Primitives.Random, parameters));
                AsymmetricCipherKeyPair pair = generator.GenerateKeyPair();
                return new AsymmetricKeyPair(
                    ((MLDsaPublicKeyParameters)pair.Public).GetEncoded(),
                    ((MLDsaPrivateKeyParameters)pair.Private).GetSeed());
            }

            public byte[] Sign(byte[] privateKey, byte[] message)
            {
                return Primitives.Run(() => Primitives.Sign(
                    new MLDsaSigner(parameters, deterministic: false),
                    new ParametersWithRandom(MLDsaPrivateKeyParameters.FromSeed(parameters, privateKey), Primitives.Random),
                    message));
            }

            public bool Verify(byte[] publicKey, byte[] message, byte[] signature)
            {
                return Primitives.Run(() => Primitives.Verify(
                    new MLDsaSigner(parameters, deterministic: false),
                    MLDsaPublicKeyParameters.FromEncoding(parameters, publicKey),
                    message,
                    signature));
            }
        }
    }
}
