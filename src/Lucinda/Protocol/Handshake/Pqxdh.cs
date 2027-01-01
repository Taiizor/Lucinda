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
        byte[] AssociatedData)
    {
        public void Wipe()
        {
            Array.ForEach([ClassicalRootKey, PostQuantumRootKey, InitiatorHeaderKey, ResponderNextHeaderKey], CryptoHelpers.SecureClear);
        }
    }

    /// <summary>What only the recipient of a handshake can read: who sent it.</summary>
    /// <param name="Identity">The identity of the initiator.</param>
    /// <param name="Certificate">A serialized <see cref="SenderCertificate"/>, if the initiator has one.</param>
    internal sealed record SealedIdentity(PublicIdentity Identity, byte[]? Certificate)
    {
        // The size of the encrypted value reveals the length of a certificate only in steps of this size.
        private const int PaddingSize = 160;

        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            byte[] content = writer.Raw(Identity.AgreementKey).Raw(Identity.SigningKeyHash).Optional(Certificate).ToArray();
            Array.Resize(ref content, (content.Length + PaddingSize - 1) / PaddingSize * PaddingSize);
            return content;
        }

        public static SealedIdentity Read(SuiteContext suite, byte[] data)
        {
            WireReader reader = new(data);
            PublicIdentity identity = new(suite, reader.Raw(suite.Agreement.PublicKeySize), reader.Raw(PublicIdentity.SigningKeyHashSize));
            return new SealedIdentity(identity, reader.Optional());
        }
    }

    /// <summary>
    /// The part of the handshake that the initiator sends in front of its messages until it gets an answer. Nobody except the recipient
    /// learns from it who the initiator is.
    /// </summary>
    internal sealed class HandshakeHeader(
        long signedPreKeyId,
        long oneTimePreKeyId,
        byte[] ephemeralKey,
        byte[]? kemCiphertext,
        byte[] sealedIdentity)
    {
        // The sealed identity can contain a certificate with two signatures.
        private const int MaxSealedIdentitySize = 16384;

        public long SignedPreKeyId { get; } = signedPreKeyId;

        /// <summary>Gets the identifier of the one-time pre-key, or zero when none was used.</summary>
        public long OneTimePreKeyId { get; } = oneTimePreKeyId;

        public byte[] EphemeralKey { get; } = ephemeralKey;

        public byte[]? KemCiphertext { get; } = kemCiphertext;

        /// <summary>Gets the encrypted <see cref="Handshake.SealedIdentity"/>.</summary>
        public byte[] SealedIdentity { get; } = sealedIdentity;

        /// <summary>Returns everything except the sealed identity.</summary>
        public byte[] GetOpenPart()
        {
            using WireWriter writer = new();
            return writer.Int64(SignedPreKeyId).Int64(OneTimePreKeyId).Raw(EphemeralKey).Raw(KemCiphertext ?? []).ToArray();
        }

        public byte[] ToBytes()
        {
            using WireWriter writer = new();
            return writer.Raw(GetOpenPart()).Vector(SealedIdentity).ToArray();
        }

        /// <summary>Reads a header at the start of the data, which the message follows.</summary>
        public static HandshakeHeader Read(SuiteContext suite, WireReader reader)
        {
            return new HandshakeHeader(
                reader.Int64(),
                reader.Int64(),
                reader.Raw(suite.Agreement.PublicKeySize),
                suite.Kem == null ? null : reader.Raw(suite.Kem.CiphertextSize),
                reader.Vector(MaxSealedIdentitySize));
        }

        /// <summary>Identifies the handshake, so that repeated headers lead to the same session.</summary>
        public byte[] GetId()
        {
            return CryptoHelpers.ComputeSha256(ToBytes());
        }
    }

    /// <summary>
    /// The PQXDH key agreement: X3DH plus a key encapsulation to a signed post-quantum pre-key.
    /// See https://signal.org/docs/specifications/pqxdh/ and docs/PROTOCOL.md for the differences.
    /// </summary>
    internal static class Pqxdh
    {
        public static (HandshakeSecrets Secrets, HandshakeHeader Header) Initiate(
            SuiteContext suite,
            IdentityKeys local,
            PreKeyBundle bundle,
            byte[]? certificate)
        {
            bundle.Verify(suite);
            PublicIdentity remote = PublicIdentity.FromKeys(suite, bundle.AgreementKey, bundle.SigningKey);
            PublicPreKey signedPreKey = bundle.SignedPreKey;
            PublicPreKey? oneTimePreKey = bundle.OneTimePreKey;

            using AsymmetricKeyPair ephemeral = suite.Agreement.GenerateKeyPair();
            byte[] ephemeralPrivate = ephemeral.PrivateKey;
            byte[] ephemeralPublic = ephemeral.PublicKey;
            byte[]? kemCiphertext = null;
            byte[]? kemSecret = null;
            suite.Kem?.Encapsulate((oneTimePreKey?.KemKey ?? signedPreKey.KemKey)!, out kemCiphertext, out kemSecret);

            byte[] identitySecret = suite.DiffieHellman(local.AgreementPrivate, signedPreKey.AgreementKey);
            byte[]?[] ephemeralSecrets =
            [
                suite.DiffieHellman(ephemeralPrivate, remote.AgreementKey),
                suite.DiffieHellman(ephemeralPrivate, signedPreKey.AgreementKey),
                oneTimePreKey == null ? null : suite.DiffieHellman(ephemeralPrivate, oneTimePreKey.AgreementKey),
                kemSecret,
            ];
            CryptoHelpers.SecureClear(ephemeralPrivate);

            HandshakeHeader open = new(signedPreKey.Id, oneTimePreKey?.Id ?? 0, ephemeralPublic, kemCiphertext, []);
            byte[] sealKey = DeriveSealKey(suite, ephemeralSecrets, open, remote);
            byte[] sealedIdentity = suite.Cipher.Encrypt(
                sealKey, suite.Label("sealed-identity"), new SealedIdentity(local.Public, certificate).ToBytes(), open.GetOpenPart());
            CryptoHelpers.SecureClear(sealKey);

            HandshakeHeader header = new(open.SignedPreKeyId, open.OneTimePreKeyId, ephemeralPublic, kemCiphertext, sealedIdentity);
            byte[] associatedData = ComputeAssociatedData(suite, local.Public, remote, header, signedPreKey, oneTimePreKey);
            return (Derive(suite, identitySecret, ephemeralSecrets, associatedData), header);
        }

        /// <summary>Finds out who started the session, and derives its keys.</summary>
        public static (HandshakeSecrets Secrets, SealedIdentity Initiator) Respond(
            SuiteContext suite,
            IdentityKeys local,
            HandshakeHeader header,
            PreKeyRecord signedPreKey,
            PreKeyRecord? oneTimePreKey)
        {
            byte[]?[] ephemeralSecrets =
            [
                suite.DiffieHellman(local.AgreementPrivate, header.EphemeralKey),
                suite.DiffieHellman(signedPreKey.AgreementPrivate, header.EphemeralKey),
                oneTimePreKey == null ? null : suite.DiffieHellman(oneTimePreKey.AgreementPrivate, header.EphemeralKey),
                suite.Kem?.Decapsulate((oneTimePreKey ?? signedPreKey).KemPrivate!, header.KemCiphertext!),
            ];

            byte[] sealKey = DeriveSealKey(suite, ephemeralSecrets, header, local.Public);
            try
            {
                byte[] opened = suite.Cipher.Decrypt(sealKey, suite.Label("sealed-identity"), header.SealedIdentity, header.GetOpenPart());
                SealedIdentity initiator = SealedIdentity.Read(suite, opened);
                byte[] identitySecret = suite.DiffieHellman(signedPreKey.AgreementPrivate, initiator.Identity.AgreementKey);
                byte[] associatedData = ComputeAssociatedData(suite, initiator.Identity, local.Public, header, signedPreKey.Public, oneTimePreKey?.Public);
                return (Derive(suite, identitySecret, ephemeralSecrets, associatedData), initiator);
            }
            finally
            {
                CryptoHelpers.SecureClear(sealKey);
                Array.ForEach(ephemeralSecrets, CryptoHelpers.SecureClear);
            }
        }

        /// <summary>
        /// Derives the key that hides the identity of the initiator. It depends on everything except DH1, which the responder can only
        /// compute when it knows the initiator.
        /// </summary>
        private static byte[] DeriveSealKey(SuiteContext suite, byte[]?[] ephemeralSecrets, HandshakeHeader header, PublicIdentity responder)
        {
            using WireWriter info = new();
            info.Text(suite.Label("sealed-identity-key")).Raw(Kdf.Hash(header.GetOpenPart())).Raw(responder.Digest);
            return DeriveKeys(ephemeralSecrets, info.ToArray(), Kdf.KeySize);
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
            PublicPreKey? oneTimePreKey)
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
                .Optional(oneTimePreKey == null ? signedPreKey.KemKey : oneTimePreKey.KemKey)
                .Vector(header.EphemeralKey)
                .Optional(header.KemCiphertext)
                .Vector(header.SealedIdentity);
            return Kdf.Hash(writer.ToArray());
        }

        private static HandshakeSecrets Derive(SuiteContext suite, byte[] identitySecret, byte[]?[] ephemeralSecrets, byte[] associatedData)
        {
            // SK = KDF(F || DH1 || DH2 || DH3 [|| DH4] [|| SS])
            byte[]?[] secrets = [identitySecret, .. ephemeralSecrets];
            using WireWriter info = new();
            info.Text(suite.Label("handshake")).Raw(associatedData);
            byte[][] keys = Kdf.SplitKeys(DeriveKeys(secrets, info.ToArray(), 4 * Kdf.KeySize));
            foreach (byte[]? secret in secrets)
            {
                CryptoHelpers.SecureClear(secret);
            }

            return new HandshakeSecrets(keys[0], keys[1], keys[2], keys[3], associatedData);
        }

        private static byte[] DeriveKeys(byte[]?[] secrets, byte[] info, int length)
        {
            using WireWriter keyMaterial = new();
            byte[] prefix = new byte[32];
            Array.Fill(prefix, (byte)0xFF);
            keyMaterial.Raw(prefix);
            foreach (byte[]? secret in secrets)
            {
                keyMaterial.Raw(secret ?? []);
            }

            byte[] input = keyMaterial.ToArray();
            byte[] keys = Kdf.Hkdf(input, new byte[64], info, length);
            CryptoHelpers.SecureClear(input);
            return keys;
        }
    }
}
#endif
