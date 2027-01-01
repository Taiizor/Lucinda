// <copyright file="PreKeyRecord.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol.Handshake
{
    /// <summary>
    /// The public part of a pre-key: a Diffie-Hellman key, a KEM key when the suite has one, and a signature by the
    /// identity key over both. Signing the one-time keys as well goes beyond X3DH and PQXDH, which leave
    /// one-time Diffie-Hellman keys unsigned.
    /// </summary>
    internal sealed class PublicPreKey(long id, byte[] agreementKey, byte[]? kemKey, byte[] signature)
    {
        public const string SignedPurpose = "signed-pre-key";
        public const string OneTimePurpose = "one-time-pre-key";
        private const int MaxKeySize = 4096;
        private const int MaxSignatureSize = 16384;

        public long Id { get; } = id;

        public byte[] AgreementKey { get; } = agreementKey;

        public byte[]? KemKey { get; } = kemKey;

        public byte[] Signature { get; } = signature;

        /// <summary>Gets the smallest possible encoding, which bounds the number of keys in a list.</summary>
        public const int MinEncodedSize = 17;

        /// <summary>Checks the key sizes and the signature of the identity.</summary>
        public void Verify(SuiteContext suite, string purpose, byte[] identityAgreementKey, byte[] identitySigningKey)
        {
            if (Id <= 0
                || AgreementKey.Length != suite.Agreement.PublicKeySize
                || (KemKey == null) != (suite.Kem == null)
                || (KemKey != null && KemKey.Length != suite.Kem!.EncapsulationKeySize))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "A pre-key does not fit the cipher suite.");
            }

            if (!suite.Signer.Verify(identitySigningKey, purpose, SignedData(identityAgreementKey, Id, AgreementKey, KemKey), Signature))
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The signature of a pre-key is invalid.");
            }
        }

        public void Write(WireWriter writer)
        {
            writer.Int64(Id).Vector(AgreementKey).Optional(KemKey).Vector(Signature);
        }

        public static PublicPreKey Read(WireReader reader)
        {
            return new PublicPreKey(
                reader.Int64(),
                reader.Vector(MaxKeySize),
                reader.Optional(MaxKeySize),
                reader.Vector(MaxSignatureSize));
        }

        /// <summary>
        /// The signature covers the agreement key of the identity, which binds the two identity keys to each other.
        /// </summary>
        public static byte[] SignedData(byte[] identityAgreementKey, long id, byte[] agreementKey, byte[]? kemKey)
        {
            using WireWriter writer = new();
            return writer.Vector(identityAgreementKey).Int64(id).Vector(agreementKey).Optional(kemKey).ToArray();
        }
    }

    /// <summary>
    /// A pre-key with its private keys.
    /// </summary>
    internal sealed class PreKeyRecord(PublicPreKey publicKey, byte[] agreementPrivate, byte[]? kemPrivate, long createdAt)
    {
        public PublicPreKey Public { get; } = publicKey;

        public byte[] AgreementPrivate { get; } = agreementPrivate;

        public byte[]? KemPrivate { get; } = kemPrivate;

        /// <summary>Gets the creation time as Unix time in seconds.</summary>
        public long CreatedAt { get; } = createdAt;

        public static PreKeyRecord Generate(SuiteContext suite, IdentityKeys identity, string purpose, long id, long now)
        {
            using AsymmetricKeyPair agreement = suite.Agreement.GenerateKeyPair();
            using AsymmetricKeyPair? kem = suite.Kem?.GenerateKeyPair();
            byte[] agreementPublic = agreement.PublicKey;
            byte[]? kemPublic = kem?.PublicKey;
            byte[] signature = suite.Signer.Sign(
                identity.SigningPrivate,
                purpose,
                PublicPreKey.SignedData(identity.AgreementPublic, id, agreementPublic, kemPublic));

            return new PreKeyRecord(new PublicPreKey(id, agreementPublic, kemPublic, signature), agreement.PrivateKey, kem?.PrivateKey, now);
        }

        /// <summary>Drops the signature, which only the peer needs. It takes most of the space.</summary>
        public PreKeyRecord WithoutSignature()
        {
            return new PreKeyRecord(new PublicPreKey(Public.Id, Public.AgreementKey, Public.KemKey, []), AgreementPrivate, KemPrivate, CreatedAt);
        }

        public void Write(WireWriter writer)
        {
            Public.Write(writer);
            writer.Vector(AgreementPrivate).Optional(KemPrivate).Int64(CreatedAt);
        }

        public static PreKeyRecord Read(WireReader reader)
        {
            return new PreKeyRecord(PublicPreKey.Read(reader), reader.Vector(), reader.Optional(), reader.Int64());
        }

        public void Wipe()
        {
            Utilities.CryptoHelpers.SecureClear(AgreementPrivate);
            Utilities.CryptoHelpers.SecureClear(KemPrivate);
        }
    }
}
#endif
