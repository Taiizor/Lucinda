// <copyright file="Pqxdh.cs" company="Lucinda">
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
    /// The keys and the associated data that both sides derive from a handshake.
    /// </summary>
    internal sealed record HandshakeSecrets(
        byte[] ClassicalRootKey,
        byte[] PostQuantumRootKey,
        byte[] InitiatorHeaderKey,
        byte[] ResponderNextHeaderKey,
        byte[] AssociatedData);

    /// <summary>
    /// The part of the handshake that the initiator sends in front of its messages until it gets an answer.
    /// </summary>
    internal sealed class HandshakeHeader(
        long signedPreKeyId,
        long oneTimePreKeyId,
        byte[] identityKey,
        byte[] identitySigningKeyHash,
        byte[] ephemeralKey,
        byte[]? kemCiphertext)
    {
        public long SignedPreKeyId { get; } = signedPreKeyId;

        /// <summary>Gets the identifier of the one-time pre-key, or zero when none was used.</summary>
        public long OneTimePreKeyId { get; } = oneTimePreKeyId;

        public byte[] IdentityKey { get; } = identityKey;

        public byte[] IdentitySigningKeyHash { get; } = identitySigningKeyHash;

        public byte[] EphemeralKey { get; } = ephemeralKey;

        public byte[]? KemCiphertext { get; } = kemCiphertext;

        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            writer.Int64(SignedPreKeyId).Int64(OneTimePreKeyId).Raw(IdentityKey).Raw(IdentitySigningKeyHash).Raw(EphemeralKey);
            if (KemCiphertext != null)
            {
                writer.Raw(KemCiphertext);
            }

            return writer.ToArray();
        }

        public static int Size(SuiteContext suite)
        {
            return 16 + (2 * suite.Agreement.PublicKeySize) + PublicIdentity.SigningKeyHashSize + (suite.Kem?.CiphertextSize ?? 0);
        }

        public static HandshakeHeader Read(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            HandshakeHeader header = new(
                reader.Int64(),
                reader.Int64(),
                reader.Raw(suite.Agreement.PublicKeySize),
                reader.Raw(PublicIdentity.SigningKeyHashSize),
                reader.Raw(suite.Agreement.PublicKeySize),
                suite.Kem == null ? null : reader.Raw(suite.Kem.CiphertextSize));
            reader.End();
            return header;
        }

        /// <summary>Identifies the handshake, so that repeated headers lead to the same session.</summary>
        public static byte[] GetId(byte[] serializedHeader)
        {
            return CryptoHelpers.ComputeSha256(serializedHeader);
        }
    }

    /// <summary>
    /// The PQXDH key agreement: X3DH plus a key encapsulation to a signed post-quantum pre-key.
    /// See https://signal.org/docs/specifications/pqxdh/ and docs/PROTOCOL.md for the differences.
    /// </summary>
    internal static class Pqxdh
    {
        public static (HandshakeSecrets Secrets, HandshakeHeader Header) Initiate(SuiteContext suite, IdentityKeys local, PreKeyBundle bundle)
        {
            bundle.Verify(suite);
            PublicIdentity remote = PublicIdentity.FromKeys(suite, bundle.AgreementKey, bundle.SigningKey);
            PublicPreKey signedPreKey = bundle.SignedPreKey;
            PublicPreKey? oneTimePreKey = bundle.OneTimePreKey;

            using AsymmetricKeyPair ephemeral = suite.Agreement.GenerateKeyPair();
            byte[] ephemeralPrivate = ephemeral.PrivateKey;
            byte[] ephemeralPublic = ephemeral.PublicKey;
            byte[]? kemKey = oneTimePreKey?.KemKey ?? signedPreKey.KemKey;
            byte[]? kemCiphertext = null;
            byte[]? kemSecret = null;
            suite.Kem?.Encapsulate(kemKey!, out kemCiphertext, out kemSecret);

            byte[]?[] secrets =
            [
                suite.DiffieHellman(local.AgreementPrivate, signedPreKey.AgreementKey),
                suite.DiffieHellman(ephemeralPrivate, remote.AgreementKey),
                suite.DiffieHellman(ephemeralPrivate, signedPreKey.AgreementKey),
                oneTimePreKey == null ? null : suite.DiffieHellman(ephemeralPrivate, oneTimePreKey.AgreementKey),
                kemSecret,
            ];
            CryptoHelpers.SecureClear(ephemeralPrivate);

            HandshakeHeader header = new(
                signedPreKey.Id,
                oneTimePreKey?.Id ?? 0,
                local.Public.AgreementKey,
                local.Public.SigningKeyHash,
                ephemeralPublic,
                kemCiphertext);
            byte[] associatedData = ComputeAssociatedData(suite, local.Public, remote, header, signedPreKey, oneTimePreKey, kemKey);
            return (Derive(suite, secrets, associatedData), header);
        }

        public static HandshakeSecrets Respond(
            SuiteContext suite,
            IdentityKeys local,
            PublicIdentity remote,
            HandshakeHeader header,
            PreKeyRecord signedPreKey,
            PreKeyRecord? oneTimePreKey)
        {
            PreKeyRecord kemRecord = oneTimePreKey ?? signedPreKey;
            byte[]?[] secrets =
            [
                suite.DiffieHellman(signedPreKey.AgreementPrivate, header.IdentityKey),
                suite.DiffieHellman(local.AgreementPrivate, header.EphemeralKey),
                suite.DiffieHellman(signedPreKey.AgreementPrivate, header.EphemeralKey),
                oneTimePreKey == null ? null : suite.DiffieHellman(oneTimePreKey.AgreementPrivate, header.EphemeralKey),
                suite.Kem?.Decapsulate(kemRecord.KemPrivate!, header.KemCiphertext!),
            ];

            byte[] associatedData = ComputeAssociatedData(
                suite,
                remote,
                local.Public,
                header,
                signedPreKey.Public,
                oneTimePreKey?.Public,
                kemRecord.Public.KemKey);
            return Derive(suite, secrets, associatedData);
        }

        /// <summary>
        /// PQXDH defines AD = IK_A || IK_B, plus the KEM key when the KEM does not bind it. This hashes the whole
        /// transcript instead. The value authenticates every message of the session.
        /// </summary>
        private static byte[] ComputeAssociatedData(
            SuiteContext suite,
            PublicIdentity initiator,
            PublicIdentity responder,
            HandshakeHeader header,
            PublicPreKey signedPreKey,
            PublicPreKey? oneTimePreKey,
            byte[]? kemKey)
        {
            using WireWriter writer = new();
            writer
                .Text(suite.Label("associated-data"))
                .Vector(initiator.Digest)
                .Vector(responder.Digest)
                .Int64(signedPreKey.Id)
                .Vector(signedPreKey.AgreementKey)
                .Int64(oneTimePreKey?.Id ?? 0)
                .Optional(oneTimePreKey?.AgreementKey)
                .Optional(kemKey)
                .Vector(header.EphemeralKey)
                .Optional(header.KemCiphertext);
            return Kdf.Hash(writer.ToArray());
        }

        private static HandshakeSecrets Derive(SuiteContext suite, byte[]?[] secrets, byte[] associatedData)
        {
            // SK = KDF(F || DH1 || DH2 || DH3 [|| DH4] [|| SS])
            using WireWriter keyMaterial = new();
            byte[] prefix = new byte[32];
            Array.Fill(prefix, (byte)0xFF);
            keyMaterial.Raw(prefix);
            foreach (byte[]? secret in secrets)
            {
                if (secret != null)
                {
                    keyMaterial.Raw(secret);
                    CryptoHelpers.SecureClear(secret);
                }
            }

            using WireWriter info = new();
            info.Text(suite.Label("handshake")).Raw(associatedData);
            byte[] input = keyMaterial.ToArray();
            byte[][] keys = Kdf.SplitKeys(Kdf.Hkdf(input, new byte[64], info.ToArray(), 4 * Kdf.KeySize));
            CryptoHelpers.SecureClear(input);
            return new HandshakeSecrets(keys[0], keys[1], keys[2], keys[3], associatedData);
        }
    }
}
#endif
