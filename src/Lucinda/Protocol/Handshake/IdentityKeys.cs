// <copyright file="IdentityKeys.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Handshake
{
    /// <summary>
    /// The public part of an identity as the handshake needs it: the Diffie-Hellman key, and a hash of the
    /// signing key. The hash keeps initial messages small, because an ML-DSA key takes more than 2 KB.
    /// </summary>
    internal sealed class PublicIdentity
    {
        public const int SigningKeyHashSize = 64;
        public const int DigestSize = 64;

        public PublicIdentity(SuiteContext suite, byte[] agreementKey, byte[] signingKeyHash)
        {
            AgreementKey = agreementKey;
            SigningKeyHash = signingKeyHash;

            using WireWriter writer = new();
            Digest = Kdf.Hash(writer.Text(suite.Label("identity")).Vector(agreementKey).Vector(signingKeyHash).ToArray());
        }

        public byte[] AgreementKey { get; }

        public byte[] SigningKeyHash { get; }

        /// <summary>Gets the 64-byte value that identifies this identity.</summary>
        public byte[] Digest { get; }

        public static PublicIdentity FromKeys(SuiteContext suite, byte[] agreementKey, byte[] signingKey)
        {
            return new PublicIdentity(suite, agreementKey, Kdf.Hash(signingKey));
        }
    }

    /// <summary>
    /// The long-term keys of the local user. Agreement and signing use separate keys.
    /// </summary>
    internal sealed class IdentityKeys
    {
        private IdentityKeys(SuiteContext suite, byte[] agreementPublic, byte[] agreementPrivate, byte[] signingPublic, byte[] signingPrivate)
        {
            AgreementPublic = agreementPublic;
            AgreementPrivate = agreementPrivate;
            SigningPublic = signingPublic;
            SigningPrivate = signingPrivate;
            Public = PublicIdentity.FromKeys(suite, agreementPublic, signingPublic);
        }

        public byte[] AgreementPublic { get; }

        public byte[] AgreementPrivate { get; }

        public byte[] SigningPublic { get; }

        public byte[] SigningPrivate { get; }

        public PublicIdentity Public { get; }

        public static IdentityKeys Generate(SuiteContext suite)
        {
            using AsymmetricKeyPair agreement = suite.Agreement.GenerateKeyPair();
            using AsymmetricKeyPair signing = suite.Signer.GenerateKeyPair();
            return new IdentityKeys(suite, agreement.PublicKey, agreement.PrivateKey, signing.PublicKey, signing.PrivateKey);
        }

        public byte[] Serialize(SuiteContext suite)
        {
            using WireWriter writer = new();
            suite.WriteHeader(writer);
            return writer
                .Vector(AgreementPublic)
                .Vector(AgreementPrivate)
                .Vector(SigningPublic)
                .Vector(SigningPrivate)
                .ToArray();
        }

        public static IdentityKeys Deserialize(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            suite.ReadHeader(reader);
            IdentityKeys keys = new(suite, reader.Vector(), reader.Vector(), reader.Vector(), reader.Vector());
            reader.End();
            if (keys.AgreementPublic.Length != suite.Agreement.PublicKeySize || keys.SigningPublic.Length != suite.Signer.PublicKeySize)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The identity keys have an unexpected size.");
            }

            return keys;
        }

        public void Wipe()
        {
            CryptoHelpers.SecureClear(AgreementPrivate);
            CryptoHelpers.SecureClear(SigningPrivate);
        }
    }
}
#endif
