// <copyright file="EllipticRatchet.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>
    /// The Double Ratchet with header encryption (section 4 of the Double Ratchet specification), reduced to the
    /// functions that produce message keys, as the Triple Ratchet needs them.
    /// </summary>
    /// <remarks>
    /// Methods change the state before the message is authenticated. Callers work on a clone and discard it when
    /// a message turns out to be invalid. Arrays are never changed in place, so clones can share them.
    /// </remarks>
    internal sealed class EllipticRatchet
    {
        private readonly SuiteContext _suite;
        private byte[] _localPrivate;
        private byte[] _localPublic;
        private byte[]? _remotePublic;
        private byte[] _rootKey;
        private byte[]? _sendingChain;
        private byte[]? _receivingChain;

        // True when the array was created by this instance, so no other clone can use it.
        private bool _ownsReceivingChain;
        private byte[]? _sendingHeaderKey;
        private byte[]? _receivingHeaderKey;
        private byte[] _nextSendingHeaderKey;
        private byte[] _nextReceivingHeaderKey;
        private uint _sent;
        private uint _received;
        private uint _previousSent;
        private SkippedKeys _skipped = new();

        private EllipticRatchet(SuiteContext suite, byte[] localPrivate, byte[] localPublic, byte[] rootKey, byte[] nextSendingHeaderKey, byte[] nextReceivingHeaderKey)
        {
            _suite = suite;
            _localPrivate = localPrivate;
            _localPublic = localPublic;
            _rootKey = rootKey;
            _nextSendingHeaderKey = nextSendingHeaderKey;
            _nextReceivingHeaderKey = nextReceivingHeaderKey;
        }

        private EllipticRatchet(EllipticRatchet source)
        {
            _suite = source._suite;
            _localPrivate = source._localPrivate;
            _localPublic = source._localPublic;
            _remotePublic = source._remotePublic;
            _rootKey = source._rootKey;
            _sendingChain = source._sendingChain;
            _receivingChain = source._receivingChain;
            _sendingHeaderKey = source._sendingHeaderKey;
            _receivingHeaderKey = source._receivingHeaderKey;
            _nextSendingHeaderKey = source._nextSendingHeaderKey;
            _nextReceivingHeaderKey = source._nextReceivingHeaderKey;
            _sent = source._sent;
            _received = source._received;
            _previousSent = source._previousSent;
            _skipped = source._skipped.Clone();
        }

        /// <summary>Gets the number of message keys that are stored for missing messages.</summary>
        public int StoredKeyCount => _skipped.Count;

        public object SkippedContent => _skipped.Content;

        /// <summary>Creates the state of the party that sends first (RatchetInitAliceHE).</summary>
        public static EllipticRatchet CreateInitiator(SuiteContext suite, byte[] sharedKey, byte[] remotePublic, byte[] headerKey, byte[] nextReceivingHeaderKey)
        {
            using AsymmetricKeyPair local = suite.Agreement.GenerateKeyPair();
            byte[] localPrivate = local.PrivateKey;
            byte[][] keys = RootKdf(suite, sharedKey, localPrivate, remotePublic);
            return new EllipticRatchet(suite, localPrivate, local.PublicKey, keys[0], keys[2], nextReceivingHeaderKey)
            {
                _remotePublic = remotePublic,
                _sendingChain = keys[1],
                _sendingHeaderKey = headerKey,
            };
        }

        /// <summary>Creates the state of the party that receives first (RatchetInitBobHE).</summary>
        public static EllipticRatchet CreateResponder(SuiteContext suite, byte[] sharedKey, byte[] localPrivate, byte[] localPublic, byte[] headerKey, byte[] nextSendingHeaderKey)
        {
            return new EllipticRatchet(suite, localPrivate, localPublic, sharedKey, nextSendingHeaderKey, headerKey);
        }

        public EllipticRatchet Clone()
        {
            return new EllipticRatchet(this);
        }

        /// <summary>Advances the sending chain.</summary>
        public EllipticSendStep NextSend()
        {
            if (_sendingChain == null || _sendingHeaderKey == null)
            {
                throw new ProtocolException(CryptoErrorCode.NoSession, "The session cannot send before it has received a message.");
            }

            (_sendingChain, byte[] messageKey) = ChainKdf(_sendingChain);
            return new EllipticSendStep(messageKey, _sendingHeaderKey, _localPublic, _previousSent, _sent++);
        }

        /// <summary>
        /// Finds the header key that <paramref name="tryOpen"/> accepts, and tells which chain it belongs to.
        /// </summary>
        public HeaderSource FindHeader(Func<byte[], bool> tryOpen, out byte[]? headerKey)
        {
            if (_receivingHeaderKey != null && tryOpen(_receivingHeaderKey))
            {
                headerKey = _receivingHeaderKey;
                return HeaderSource.Current;
            }

            if (tryOpen(_nextReceivingHeaderKey))
            {
                headerKey = _nextReceivingHeaderKey;
                return HeaderSource.Next;
            }

            foreach (byte[] candidate in _skipped.ChainIds)
            {
                if (!ReferenceEquals(candidate, _receivingHeaderKey) && tryOpen(candidate))
                {
                    headerKey = candidate;
                    return HeaderSource.Skipped;
                }
            }

            headerKey = null;
            return HeaderSource.None;
        }

        /// <summary>Returns the message key for a received header, and performs a ratchet step when it is due.</summary>
        public byte[] Receive(HeaderSource source, byte[] headerKey, byte[] remotePublic, uint previousSent, uint number, RatchetLimits limits)
        {
            if (source == HeaderSource.Next)
            {
                SkipTo(previousSent, limits);
                Step(remotePublic);
            }
            else if (source == HeaderSource.Skipped || number < _received)
            {
                return _skipped.Take(headerKey, number, limits.OldestAllowed)
                    ?? throw new ProtocolException(CryptoErrorCode.DuplicateMessage, "The message was already received, or its key has expired.");
            }

            SkipTo(number, limits);
            return AdvanceReceiving();
        }

        public bool NeedsPruning(RatchetLimits limits)
        {
            return _skipped.NeedsPruning(limits.MaxStoredKeys, limits.OldestAllowed);
        }

        public void Prune(RatchetLimits limits)
        {
            _skipped.Prune(limits.MaxStoredKeys, limits.OldestAllowed);
        }

        public IEnumerable<byte[]?> Secrets(bool includeSkipped)
        {
            IEnumerable<byte[]?> secrets =
            [
                _localPrivate,
                _rootKey,
                _sendingChain,
                _receivingChain,
                _sendingHeaderKey,
                _receivingHeaderKey,
                _nextSendingHeaderKey,
                _nextReceivingHeaderKey,
            ];
            return includeSkipped ? secrets.Concat(_skipped.Secrets()) : secrets;
        }

        public void Write(WireWriter writer)
        {
            writer
                .Vector(_localPrivate)
                .Vector(_localPublic)
                .Optional(_remotePublic)
                .Vector(_rootKey)
                .Optional(_sendingChain)
                .Optional(_receivingChain)
                .Optional(_sendingHeaderKey)
                .Optional(_receivingHeaderKey)
                .Vector(_nextSendingHeaderKey)
                .Vector(_nextReceivingHeaderKey)
                .UInt32(_sent)
                .UInt32(_received)
                .UInt32(_previousSent);
            _skipped.Write(writer);
        }

        public static EllipticRatchet Read(SuiteContext suite, WireReader reader)
        {
            byte[] localPrivate = reader.Vector();
            byte[] localPublic = reader.Vector();
            byte[]? remotePublic = reader.Optional();
            byte[] rootKey = reader.Vector();
            byte[]? sendingChain = reader.Optional();
            byte[]? receivingChain = reader.Optional();
            byte[]? sendingHeaderKey = reader.Optional();
            byte[]? receivingHeaderKey = reader.Optional();
            return new EllipticRatchet(suite, localPrivate, localPublic, rootKey, reader.Vector(), reader.Vector())
            {
                _remotePublic = remotePublic,
                _sendingChain = sendingChain,
                _receivingChain = receivingChain,
                _sendingHeaderKey = sendingHeaderKey,
                _receivingHeaderKey = receivingHeaderKey,
                _sent = reader.UInt32(),
                _received = reader.UInt32(),
                _previousSent = reader.UInt32(),
                _skipped = SkippedKeys.Read(reader),
            };
        }

        /// <summary>KDF_CK: HMAC with the chain key and one constant per output. Also used by sender keys.</summary>
        public static (byte[] ChainKey, byte[] MessageKey) ChainKdf(byte[] chainKey)
        {
            byte[] message = Kdf.Hmac(Kdf.RequireKey(chainKey), [0x01]);
            byte[] next = Kdf.Hmac(chainKey, [0x02]);
            (byte[] ChainKey, byte[] MessageKey) result = (next[..Kdf.KeySize], message[..Kdf.KeySize]);
            Utilities.CryptoHelpers.SecureClear(message);
            Utilities.CryptoHelpers.SecureClear(next);
            return result;
        }

        /// <summary>KDF_RK_HE: returns a new root key, a chain key and the next header key.</summary>
        private static byte[][] RootKdf(SuiteContext suite, byte[] rootKey, byte[] localPrivate, byte[] remotePublic)
        {
            byte[] secret = suite.DiffieHellman(localPrivate, remotePublic);
            byte[][] keys = Kdf.SplitKeys(Kdf.Hkdf(secret, rootKey, suite.Label("elliptic-root"), 3 * Kdf.KeySize));
            Utilities.CryptoHelpers.SecureClear(secret);
            return keys;
        }

        /// <summary>DHRatchetHE.</summary>
        private void Step(byte[] remotePublic)
        {
            _previousSent = _sent;
            _sent = 0;
            _received = 0;
            _sendingHeaderKey = _nextSendingHeaderKey;
            _receivingHeaderKey = _nextReceivingHeaderKey;
            _remotePublic = remotePublic;

            byte[][] receiving = RootKdf(_suite, _rootKey, _localPrivate, remotePublic);
            ReplaceReceivingChain(receiving[1]);
            _nextReceivingHeaderKey = receiving[2];

            using AsymmetricKeyPair local = _suite.Agreement.GenerateKeyPair();
            _localPrivate = local.PrivateKey;
            _localPublic = local.PublicKey;
            byte[][] sending = RootKdf(_suite, receiving[0], _localPrivate, remotePublic);
            Utilities.CryptoHelpers.SecureClear(receiving[0]);
            _rootKey = sending[0];
            _sendingChain = sending[1];
            _nextSendingHeaderKey = sending[2];
        }

        private void SkipTo(uint until, RatchetLimits limits)
        {
            if (_receivingChain == null)
            {
                return;
            }

            byte[] headerKey = _receivingHeaderKey!;
            SkippedKeys.Skip(
                _received,
                until,
                limits.MaxSkip,
                AdvanceReceiving,
                (number, key) => _skipped.Add(headerKey, number, key, limits.Now));
        }

        private byte[] AdvanceReceiving()
        {
            (byte[] next, byte[] messageKey) = ChainKdf(_receivingChain!);
            ReplaceReceivingChain(next);
            _received++;
            return messageKey;
        }

        private void ReplaceReceivingChain(byte[] next)
        {
            // Keys between two messages belong to nobody else. A key from before the clone is wiped when the original is.
            if (_ownsReceivingChain)
            {
                Utilities.CryptoHelpers.SecureClear(_receivingChain);
            }

            _receivingChain = next;
            _ownsReceivingChain = true;
        }
    }

    /// <summary>The result of advancing the sending chain of the elliptic ratchet.</summary>
    internal readonly record struct EllipticSendStep(byte[] MessageKey, byte[] HeaderKey, byte[] PublicKey, uint PreviousSent, uint Number);

    /// <summary>Tells which header key opened a header.</summary>
    internal enum HeaderSource
    {
        /// <summary>No key opened the header.</summary>
        None,

        /// <summary>The key of the current receiving chain.</summary>
        Current,

        /// <summary>The next header key, so the message starts a new chain.</summary>
        Next,

        /// <summary>The key of an earlier chain with missing messages.</summary>
        Skipped,
    }
}
#endif
