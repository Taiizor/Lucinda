// <copyright file="TripleRatchet.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol.Handshake;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>
    /// The Triple Ratchet (section 6 of the Double Ratchet specification): the elliptic Double Ratchet and the
    /// post-quantum ratchet run in parallel, and every message key is derived from both. With a classical suite
    /// the post-quantum part is missing.
    /// </summary>
    /// <remarks>
    /// <see cref="Encrypt"/> and <see cref="Decrypt"/> change the state even when they throw. Call them on a
    /// <see cref="Clone"/>, and keep the clone only when they succeed.
    /// </remarks>
    internal sealed class TripleRatchet
    {
        // Two counters, and three counters with the kind of message.
        private const int EllipticFieldsSize = 8;
        private const int PostQuantumFieldsSize = 13;
        private readonly SuiteContext _suite;
        private readonly byte[] _associatedData;
        private readonly EllipticRatchet _elliptic;
        private readonly PostQuantumRatchet? _postQuantum;

        private TripleRatchet(SuiteContext suite, byte[] associatedData, EllipticRatchet elliptic, PostQuantumRatchet? postQuantum)
        {
            _suite = suite;
            _associatedData = associatedData;
            _elliptic = elliptic;
            _postQuantum = postQuantum;
        }

        /// <summary>Gets the number of completed post-quantum key exchanges.</summary>
        public uint PostQuantumEpoch => _postQuantum?.Epoch ?? 0;

        public int StoredKeyCount => _elliptic.StoredKeyCount;

        public static TripleRatchet CreateInitiator(SuiteContext suite, HandshakeSecrets secrets, byte[] remoteSignedPreKey)
        {
            TripleRatchet ratchet = new(
                suite,
                secrets.AssociatedData,
                EllipticRatchet.CreateInitiator(suite, secrets.ClassicalRootKey, remoteSignedPreKey, secrets.InitiatorHeaderKey, secrets.ResponderNextHeaderKey),
                suite.Kem == null ? null : PostQuantumRatchet.Create(suite, true, secrets.PostQuantumRootKey));

            // Both root keys were replaced. The responder still uses the classical one until the first message.
            CryptoHelpers.SecureClear(secrets.ClassicalRootKey);
            CryptoHelpers.SecureClear(secrets.PostQuantumRootKey);
            return ratchet;
        }

        public static TripleRatchet CreateResponder(SuiteContext suite, HandshakeSecrets secrets, PreKeyRecord signedPreKey)
        {
            TripleRatchet ratchet = new(
                suite,
                secrets.AssociatedData,
                EllipticRatchet.CreateResponder(
                    suite,
                    secrets.ClassicalRootKey,
                    [.. signedPreKey.AgreementPrivate],
                    signedPreKey.Public.AgreementKey,
                    secrets.InitiatorHeaderKey,
                    secrets.ResponderNextHeaderKey),
                suite.Kem == null ? null : PostQuantumRatchet.Create(suite, false, secrets.PostQuantumRootKey));
            CryptoHelpers.SecureClear(secrets.PostQuantumRootKey);
            return ratchet;
        }

        public bool NeedsPruning(RatchetLimits limits)
        {
            return _elliptic.NeedsPruning(limits) || _postQuantum?.NeedsPruning(limits) == true;
        }

        /// <summary>Deletes stored message keys that are too old or too many.</summary>
        public void Prune(RatchetLimits limits)
        {
            _elliptic.Prune(limits);
            _postQuantum?.Prune(limits);
        }

        public TripleRatchet Clone()
        {
            return new TripleRatchet(_suite, _associatedData, _elliptic.Clone(), _postQuantum?.Clone());
        }

        public byte[] Encrypt(byte[] plaintext, RatchetLimits limits)
        {
            EllipticSendStep step = _elliptic.NextSend();
            using WireWriter header = new();
            header.Raw(step.PublicKey).UInt32(step.PreviousSent).UInt32(step.Number);

            byte[]? postQuantumKey = null;
            if (_postQuantum != null)
            {
                (PostQuantumHeader fields, postQuantumKey) = _postQuantum.NextSend(limits.PostQuantumInterval);
                header.UInt32(fields.Epoch).UInt32(fields.PreviousSent).UInt32(fields.Number).Byte((byte)fields.Kind).Raw(fields.Data);
            }

            byte[] encryptedHeader = AuthenticatedCipher.Encrypt(step.HeaderKey, _suite.Label("header"), header.ToArray(), _associatedData);
            byte[] key = Combine(step.MessageKey, postQuantumKey);
            byte[] body = AuthenticatedCipher.Encrypt(key, _suite.Label("message"), plaintext, BodyAssociatedData(encryptedHeader));
            CryptoHelpers.SecureClear(key);

            using WireWriter message = new();
            return message.Vector(encryptedHeader).Raw(body).ToArray();
        }

        /// <summary>
        /// Tells whether the message was encrypted for this session. The state does not change.
        /// </summary>
        public bool Recognizes(byte[] message)
        {
            return OpenHeader(new WireReader(message).Vector(), out _, out _) != HeaderSource.None;
        }

        public byte[] Decrypt(byte[] message, RatchetLimits limits)
        {
            WireReader reader = new(message);
            byte[] encryptedHeader = reader.Vector();
            byte[] body = reader.Rest();
            HeaderSource source = OpenHeader(encryptedHeader, out byte[]? header, out byte[]? headerKey);
            if (source == HeaderSource.None)
            {
                throw new ProtocolException(CryptoErrorCode.AuthenticationFailed, "The message does not belong to this session.");
            }

            WireReader fields = new(header!);
            byte[] messageKey = _elliptic.Receive(
                source,
                headerKey!,
                fields.Raw(_suite.Agreement.PublicKeySize),
                fields.UInt32(),
                fields.UInt32(),
                limits);

            byte[]? postQuantumKey = null;
            if (_postQuantum != null)
            {
                uint epoch = fields.UInt32();
                uint previousSent = fields.UInt32();
                uint number = fields.UInt32();
                KemMessageKind kind = (KemMessageKind)fields.Byte();
                byte[] data = fields.Raw(KemExchange.DataSize(_suite, kind));
                postQuantumKey = _postQuantum.Receive(new PostQuantumHeader(epoch, previousSent, number, kind, data), limits);
            }

            fields.End();
            byte[] combined = Combine(messageKey, postQuantumKey);
            try
            {
                return AuthenticatedCipher.Decrypt(combined, _suite.Label("message"), body, BodyAssociatedData(encryptedHeader));
            }
            finally
            {
                CryptoHelpers.SecureClear(combined);
            }
        }

        public void Write(WireWriter writer)
        {
            writer.Vector(_associatedData);
            _elliptic.Write(writer);
            writer.Bool(_postQuantum != null);
            _postQuantum?.Write(writer);
        }

        public static TripleRatchet Read(SuiteContext suite, WireReader reader)
        {
            byte[] associatedData = reader.Vector();
            EllipticRatchet elliptic = EllipticRatchet.Read(suite, reader);
            PostQuantumRatchet? postQuantum = reader.Bool() ? PostQuantumRatchet.Read(suite, reader) : null;
            return (postQuantum == null) == (suite.Kem == null)
                ? new TripleRatchet(suite, associatedData, elliptic, postQuantum)
                : throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The session does not fit the cipher suite.");
        }

        /// <summary>
        /// Wipes every secret that this state has and <paramref name="other"/> has not. With a successor it removes the
        /// used keys, and on a discarded clone it removes the keys that were derived in vain.
        /// </summary>
        public void WipeExcept(TripleRatchet? other)
        {
            // Skipped keys are only compared when they changed, because there can be many of them.
            bool skippedChanged = other == null
                || !ReferenceEquals(_elliptic.SkippedContent, other._elliptic.SkippedContent)
                || !ReferenceEquals(_postQuantum?.SkippedContent, other._postQuantum?.SkippedContent);
            HashSet<byte[]> kept = new(ReferenceEqualityComparer.Instance);
            if (other != null)
            {
                foreach (byte[]? secret in other.Secrets(true))
                {
                    if (secret != null)
                    {
                        kept.Add(secret);
                    }
                }
            }

            foreach (byte[]? secret in Secrets(skippedChanged))
            {
                if (secret != null && !kept.Contains(secret))
                {
                    CryptoHelpers.SecureClear(secret);
                }
            }
        }

        private IEnumerable<byte[]?> Secrets(bool includeSkipped)
        {
            IEnumerable<byte[]?> secrets = _elliptic.Secrets(includeSkipped);
            return _postQuantum == null ? secrets : secrets.Concat(_postQuantum.Secrets(includeSkipped));
        }

        private HeaderSource OpenHeader(byte[] encryptedHeader, out byte[]? header, out byte[]? headerKey)
        {
            header = null;
            headerKey = null;

            // Only a few sizes are possible. Checking them first keeps a large forged header from being authenticated with every
            // stored header key.
            if (!IsHeaderSize(encryptedHeader.Length))
            {
                return HeaderSource.None;
            }

            byte[]? opened = null;
            string label = _suite.Label("header");
            HeaderSource source = _elliptic.FindHeader(
                key => (opened = AuthenticatedCipher.TryDecrypt(key, label, encryptedHeader, _associatedData)) != null,
                out headerKey);
            header = opened;
            return source;
        }

        private bool IsHeaderSize(int encryptedSize)
        {
            int fixedSize = _suite.Agreement.PublicKeySize + EllipticFieldsSize;
            return _suite.Kem == null
                ? encryptedSize == AuthenticatedCipher.EncryptedSize(fixedSize)
                : Enum.GetValues<KemMessageKind>().Any(kind => encryptedSize
                    == AuthenticatedCipher.EncryptedSize(fixedSize + PostQuantumFieldsSize + KemExchange.DataSize(_suite, kind)));
        }

        /// <summary>KDF_HYBRID.</summary>
        private byte[] Combine(byte[] ellipticKey, byte[]? postQuantumKey)
        {
            byte[] key = Kdf.Hkdf(ellipticKey, postQuantumKey, _suite.Label("hybrid-message-key"), Kdf.KeySize);
            CryptoHelpers.SecureClear(ellipticKey);
            CryptoHelpers.SecureClear(postQuantumKey);
            return key;
        }

        private byte[] BodyAssociatedData(byte[] encryptedHeader)
        {
            return CryptoHelpers.Concatenate(_associatedData, encryptedHeader);
        }
    }
}
#endif
