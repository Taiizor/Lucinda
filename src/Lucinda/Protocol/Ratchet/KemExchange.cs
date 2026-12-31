// <copyright file="KemExchange.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>What a post-quantum key exchange message contains.</summary>
    internal enum KemMessageKind : byte
    {
        /// <summary>No key material.</summary>
        None = 0,

        /// <summary>An encapsulation key for the next epoch.</summary>
        EncapsulationKey = 1,

        /// <summary>A ciphertext that completes the epoch of the message.</summary>
        Ciphertext = 2,
    }

    /// <summary>
    /// A Sparse Continuous Key Agreement (section 5.1 of the Double Ratchet specification) on top of an ordinary KEM.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Signal uses the ML-KEM Braid protocol here, which splits encapsulation into two steps to send keys in small
    /// chunks. The ML-KEM APIs of .NET do not offer that. This class sends whole keys and ciphertexts instead, with the
    /// same roles: the parties take turns, one sends an encapsulation key, the other answers with a ciphertext.
    /// </para>
    /// <para>
    /// Everything is repeated in each message until the other side confirms it, so lost messages do no harm.
    /// The exchange has no authentication of its own. Its messages travel in the encrypted header, and the state is
    /// only kept when the whole message is authentic.
    /// </para>
    /// </remarks>
    internal sealed class KemExchange
    {
        private readonly SuiteContext _suite;
        private readonly bool _isInitiator;
        private byte[]? _ownPrivate;
        private byte[]? _ownPublic;
        private byte[]? _peerKey;
        private byte[]? _ciphertext;
        private bool _confirmed;
        private uint _messagesInEpoch;

        public KemExchange(SuiteContext suite, bool isInitiator)
        {
            _suite = suite;
            _isInitiator = isInitiator;
        }

        private KemExchange(KemExchange source)
        {
            _suite = source._suite;
            _isInitiator = source._isInitiator;
            _ownPrivate = source._ownPrivate;
            _ownPublic = source._ownPublic;
            _peerKey = source._peerKey;
            _ciphertext = source._ciphertext;
            _confirmed = source._confirmed;
            _messagesInEpoch = source._messagesInEpoch;
            Epoch = source.Epoch;
        }

        /// <summary>
        /// Gets the latest epoch whose key both sides have after they processed the messages so far.
        /// </summary>
        public uint Epoch { get; private set; }

        /// <summary>The initiator provides the encapsulation key in odd epochs, the responder in even ones.</summary>
        private bool ProvidesNextKey => _isInitiator == (Epoch % 2 == 0);

        public KemExchange Clone()
        {
            return new KemExchange(this);
        }

        /// <summary>
        /// SCKASend: returns the message to attach, and the key of a new epoch when this message completes one.
        /// </summary>
        public (KemMessageKind Kind, byte[] Data, byte[]? NewEpochKey) Send(int interval)
        {
            byte[]? epochKey = null;
            if (_peerKey != null)
            {
                _suite.Kem!.Encapsulate(_peerKey, out byte[] ciphertext, out byte[] secret);
                epochKey = DeriveEpochKey(secret, Epoch + 1, _peerKey, ciphertext);
                _ciphertext = ciphertext;
                _peerKey = null;
                CompleteEpoch(confirmed: false);
            }

            _messagesInEpoch++;
            if (_ciphertext != null)
            {
                return (KemMessageKind.Ciphertext, _ciphertext, epochKey);
            }

            if (_confirmed && ProvidesNextKey && _messagesInEpoch > (uint)interval)
            {
                if (_ownPrivate == null)
                {
                    using AsymmetricKeyPair pair = _suite.Kem!.GenerateKeyPair();
                    _ownPrivate = pair.PrivateKey;
                    _ownPublic = pair.PublicKey;
                }

                return (KemMessageKind.EncapsulationKey, _ownPublic!, null);
            }

            return (KemMessageKind.None, [], null);
        }

        /// <summary>
        /// SCKAReceive: processes a message that was sent in <paramref name="epoch"/>, and returns the key of a new epoch
        /// when it completes one.
        /// </summary>
        public byte[]? Receive(uint epoch, KemMessageKind kind, byte[] data)
        {
            byte[]? epochKey = null;
            if (kind == KemMessageKind.Ciphertext && epoch == Epoch + 1 && _ownPrivate != null)
            {
                byte[] secret = _suite.Kem!.Decapsulate(_ownPrivate, data);
                epochKey = DeriveEpochKey(secret, epoch, _ownPublic!, data);
                _ownPrivate = null;
                _ownPublic = null;
                CompleteEpoch(confirmed: true);
            }

            if (epoch > Epoch)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The message belongs to an unknown post-quantum epoch.");
            }

            if (epoch == Epoch)
            {
                // The other side sends in this epoch, so it has the key and needs no more ciphertexts.
                _confirmed = true;
                _ciphertext = null;
                _messagesInEpoch++;

                if (kind == KemMessageKind.EncapsulationKey && !ProvidesNextKey && _peerKey == null)
                {
                    // An invalid key has to be rejected together with its message. Later it would make sending fail.
                    _suite.Kem!.Encapsulate(data, out _, out byte[] unused);
                    Utilities.CryptoHelpers.SecureClear(unused);
                    _peerKey = data;
                }
            }

            return epochKey;
        }

        public IEnumerable<byte[]?> Secrets()
        {
            return [_ownPrivate];
        }

        public void Write(WireWriter writer)
        {
            writer
                .Bool(_isInitiator)
                .UInt32(Epoch)
                .Optional(_ownPrivate)
                .Optional(_ownPublic)
                .Optional(_peerKey)
                .Optional(_ciphertext)
                .Bool(_confirmed)
                .UInt32(_messagesInEpoch);
        }

        public static KemExchange Read(SuiteContext suite, WireReader reader)
        {
            return new KemExchange(suite, reader.Bool())
            {
                Epoch = reader.UInt32(),
                _ownPrivate = reader.Optional(),
                _ownPublic = reader.Optional(),
                _peerKey = reader.Optional(),
                _ciphertext = reader.Optional(),
                _confirmed = reader.Bool(),
                _messagesInEpoch = reader.UInt32(),
            };
        }

        /// <summary>Returns the size of the data for a kind of message.</summary>
        public static int DataSize(SuiteContext suite, KemMessageKind kind)
        {
            return kind switch
            {
                KemMessageKind.None => 0,
                KemMessageKind.EncapsulationKey => suite.Kem!.EncapsulationKeySize,
                KemMessageKind.Ciphertext => suite.Kem!.CiphertextSize,
                _ => throw new ProtocolException(CryptoErrorCode.InvalidFormat, "Unknown kind of post-quantum message."),
            };
        }

        private void CompleteEpoch(bool confirmed)
        {
            Epoch++;
            _confirmed = confirmed;
            _messagesInEpoch = 0;
        }

        private byte[] DeriveEpochKey(byte[] secret, uint epoch, byte[] encapsulationKey, byte[] ciphertext)
        {
            using WireWriter info = new();
            info.Text(_suite.Label("post-quantum-epoch")).UInt32(epoch).Raw(Kdf.Hash(encapsulationKey)).Raw(Kdf.Hash(ciphertext));
            byte[] key = Kdf.Hkdf(secret, null, info.ToArray(), Kdf.KeySize);
            Utilities.CryptoHelpers.SecureClear(secret);
            return key;
        }
    }
}
#endif
