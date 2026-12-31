// <copyright file="ICryptoProvider.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;

namespace Lucinda.Providers
{
    /// <summary>
    /// Supplies the algorithms of a <see cref="CipherSuite"/>.
    /// Lucinda asks the configured provider first and falls back to <see cref="DotNetCryptoProvider"/>
    /// for algorithms that the provider does not supply.
    /// </summary>
    public interface ICryptoProvider
    {
        /// <summary>Gets the name of the provider, for diagnostics.</summary>
        string Name { get; }

        /// <summary>Gets a Diffie-Hellman implementation.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns>The implementation, or <c>null</c> when it is not available on this platform.</returns>
        IKeyAgreement? GetKeyAgreement(KeyAgreementAlgorithm algorithm);

        /// <summary>Gets a key encapsulation implementation.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns>The implementation, or <c>null</c> when it is not available on this platform.</returns>
        IKeyEncapsulation? GetKeyEncapsulation(KeyEncapsulationAlgorithm algorithm);

        /// <summary>Gets a signature implementation.</summary>
        /// <param name="algorithm">The algorithm.</param>
        /// <returns>The implementation, or <c>null</c> when it is not available on this platform.</returns>
        ISignatureScheme? GetSignature(SignatureAlgorithm algorithm);

        /// <summary>Gets an implementation of AES-CBC.</summary>
        /// <returns>The implementation, or <c>null</c> when it is not available on this platform.</returns>
        IAesCbc? GetAesCbc();
    }

    /// <summary>
    /// A stateless Diffie-Hellman algorithm. Implementations must be thread-safe and must throw
    /// <see cref="System.Security.Cryptography.CryptographicException"/> for invalid keys.
    /// </summary>
    public interface IKeyAgreement
    {
        /// <summary>Gets the size of an encoded public key in bytes.</summary>
        int PublicKeySize { get; }

        /// <summary>Generates a key pair.</summary>
        /// <returns>The key pair.</returns>
        AsymmetricKeyPair GenerateKeyPair();

        /// <summary>
        /// Computes the shared secret. For P-384 this is SHA-384 of the shared x-coordinate, because that is the
        /// only form that every supported platform offers. For X25519 it is the raw RFC 7748 output.
        /// </summary>
        /// <param name="privateKey">The own private key.</param>
        /// <param name="publicKey">The public key of the other party.</param>
        /// <returns>The shared secret.</returns>
        byte[] DeriveSharedSecret(byte[] privateKey, byte[] publicKey);
    }

    /// <summary>
    /// A stateless key encapsulation mechanism. Implementations must be thread-safe and must throw
    /// <see cref="System.Security.Cryptography.CryptographicException"/> for invalid keys and ciphertexts.
    /// </summary>
    public interface IKeyEncapsulation
    {
        /// <summary>Gets the size of an encoded encapsulation (public) key in bytes.</summary>
        int EncapsulationKeySize { get; }

        /// <summary>Gets the size of a ciphertext in bytes.</summary>
        int CiphertextSize { get; }

        /// <summary>Generates a key pair.</summary>
        /// <returns>The key pair.</returns>
        AsymmetricKeyPair GenerateKeyPair();

        /// <summary>Creates a shared secret and encrypts it for the holder of the private key.</summary>
        /// <param name="encapsulationKey">The public key of the recipient.</param>
        /// <param name="ciphertext">Receives the ciphertext for the recipient.</param>
        /// <param name="sharedSecret">Receives the shared secret (32 bytes).</param>
        void Encapsulate(byte[] encapsulationKey, out byte[] ciphertext, out byte[] sharedSecret);

        /// <summary>Recovers the shared secret from a ciphertext.</summary>
        /// <param name="privateKey">The own private key.</param>
        /// <param name="ciphertext">The ciphertext.</param>
        /// <returns>The shared secret (32 bytes).</returns>
        byte[] Decapsulate(byte[] privateKey, byte[] ciphertext);
    }

    /// <summary>
    /// A stateless signature algorithm. Implementations must be thread-safe and must throw
    /// <see cref="System.Security.Cryptography.CryptographicException"/> for invalid keys.
    /// </summary>
    public interface ISignatureScheme
    {
        /// <summary>Gets the size of an encoded public key in bytes.</summary>
        int PublicKeySize { get; }

        /// <summary>Gets the size of a signature in bytes.</summary>
        int SignatureSize { get; }

        /// <summary>Generates a key pair.</summary>
        /// <returns>The key pair.</returns>
        AsymmetricKeyPair GenerateKeyPair();

        /// <summary>Signs a message.</summary>
        /// <param name="privateKey">The private key.</param>
        /// <param name="message">The message.</param>
        /// <returns>The signature.</returns>
        byte[] Sign(byte[] privateKey, byte[] message);

        /// <summary>Verifies a signature.</summary>
        /// <param name="publicKey">The public key.</param>
        /// <param name="message">The message.</param>
        /// <param name="signature">The signature.</param>
        /// <returns><c>true</c> when the signature is valid.</returns>
        bool Verify(byte[] publicKey, byte[] message, byte[] signature);
    }
}
#endif
