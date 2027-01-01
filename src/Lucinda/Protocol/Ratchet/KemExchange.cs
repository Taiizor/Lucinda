// <copyright file="KemExchange.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>What the chunk in a header belongs to.</summary>
    internal enum KemMessageKind : byte
    {
        /// <summary>Nothing. The chunk is only there so that all headers have the same size.</summary>
        None = 0,

        /// <summary>The encapsulation key for the epoch after the one of the message.</summary>
        EncapsulationKey = 1,

        /// <summary>The ciphertext for the epoch after the one of the message.</summary>
        Ciphertext = 2,
    }

    /// <summary>The part of a header that carries the post-quantum key exchange.</summary>
    /// <param name="Kind">What the chunk belongs to.</param>
    /// <param name="Number">The number of the chunk.</param>
    /// <param name="Chunk">The chunk, see <see cref="ErasureCode"/>.</param>
    internal readonly record struct KemMessage(KemMessageKind Kind, ushort Number, byte[] Chunk);

    /// <summary>
    /// A Sparse Continuous Key Agreement (section 5.1 of the Double Ratchet specification) on top of an ordinary KEM.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The parties take turns. One of them sends an encapsulation key in chunks, one per message. When enough of them have arrived, the
    /// other one answers with a ciphertext in chunks. Signal uses the ML-KEM Braid protocol here, which splits the encapsulation into two
    /// steps, so that both can be under way at the same time. The ML-KEM functions of .NET do not offer that.
    /// </para>
    /// <para>
    /// The side that encapsulates has the key of the new epoch first. It goes on sending in the old epoch until the other side has
    /// used the new one, which shows that the ciphertext has arrived. Every chunk is different, so it does not matter which messages get lost.
    /// </para>
    /// <para>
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
        private bool _confirmed = true;
        private ushort _nextChunk;

        // Immutable, because clones share it.
        private IReadOnlyList<(ushort Number, byte[] Data)> _received = [];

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
            _nextChunk = source._nextChunk;
            _received = source._received;
            Epoch = source.Epoch;
        }

        /// <summary>Gets the latest epoch whose key this side has.</summary>
        public uint Epoch { get; private set; }

        /// <summary>Gets the latest epoch whose key both sides have for certain. Messages are sent in it.</summary>
        public uint SendingEpoch => _confirmed ? Epoch : Epoch - 1;

        /// <summary>The initiator provides the encapsulation key of odd epochs, the responder that of even ones.</summary>
        private bool ProvidesNextKey => _isInitiator == (Epoch % 2 == 0);

        public KemExchange Clone()
        {
            return new KemExchange(this);
        }

        /// <summary>
        /// SCKASend: returns the message to attach, and the key of a new epoch when this message starts one.
        /// </summary>
        public (KemMessage Message, byte[]? NewEpochKey) Send()
        {
            byte[]? epochKey = null;
            if (_peerKey != null)
            {
                _suite.Kem!.Encapsulate(_peerKey, out byte[] ciphertext, out byte[] secret);
                epochKey = DeriveEpochKey(secret, Epoch + 1, _peerKey, ciphertext);
                _ciphertext = ciphertext;
                _peerKey = null;
                StartEpoch(confirmed: false);
            }

            if (_ciphertext != null)
            {
                return (NextChunk(KemMessageKind.Ciphertext, _ciphertext), epochKey);
            }

            if (ProvidesNextKey)
            {
                if (_ownPrivate == null)
                {
                    using AsymmetricKeyPair pair = _suite.Kem!.GenerateKeyPair();
                    _ownPrivate = pair.PrivateKey;
                    _ownPublic = pair.PublicKey;
                }

                return (NextChunk(KemMessageKind.EncapsulationKey, _ownPublic!), null);
            }

            return (new KemMessage(KemMessageKind.None, 0, new byte[_suite.KemChunkSize]), null);
        }

        /// <summary>
        /// SCKAReceive: processes a message that was sent in <paramref name="epoch"/>, and returns the key of a new epoch
        /// when it completes one.
        /// </summary>
        public byte[]? Receive(uint epoch, KemMessage message)
        {
            if (epoch > Epoch)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The message belongs to an unknown post-quantum epoch.");
            }

            if (epoch < Epoch)
            {
                return null;
            }

            // The other side sends in this epoch, so it has the key and needs no more chunks of the ciphertext.
            if (!_confirmed)
            {
                _confirmed = true;
                _ciphertext = null;
                _nextChunk = 0;
            }

            if (message.Kind == KemMessageKind.EncapsulationKey && !ProvidesNextKey && _peerKey == null)
            {
                byte[]? key = Collect(message, _suite.Kem!.EncapsulationKeySize);
                if (key != null)
                {
                    // An invalid key has to be rejected together with its last chunk. Later it would make sending fail.
                    _suite.Kem.Encapsulate(key, out _, out byte[] unused);
                    Utilities.CryptoHelpers.SecureClear(unused);
                    _peerKey = key;
                }
            }
            else if (message.Kind == KemMessageKind.Ciphertext && _ownPrivate != null)
            {
                byte[]? ciphertext = Collect(message, _suite.Kem!.CiphertextSize);
                if (ciphertext != null)
                {
                    byte[] secret = _suite.Kem.Decapsulate(_ownPrivate, ciphertext);
                    byte[] epochKey = DeriveEpochKey(secret, Epoch + 1, _ownPublic!, ciphertext);
                    _ownPrivate = null;
                    _ownPublic = null;
                    StartEpoch(confirmed: true);
                    return epochKey;
                }
            }

            return null;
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
                .UInt16(_nextChunk)
                .UInt32((uint)_received.Count);
            foreach ((ushort number, byte[] data) in _received)
            {
                writer.UInt16(number).Raw(data);
            }
        }

        public static KemExchange Read(SuiteContext suite, WireReader reader)
        {
            KemExchange exchange = new(suite, reader.Bool())
            {
                Epoch = reader.UInt32(),
                _ownPrivate = reader.Optional(),
                _ownPublic = reader.Optional(),
                _peerKey = reader.Optional(),
                _ciphertext = reader.Optional(),
                _confirmed = reader.Bool(),
                _nextChunk = reader.UInt16(),
            };
            (ushort, byte[])[] received = new (ushort, byte[])[reader.Count(2 + suite.KemChunkSize)];
            for (int i = 0; i < received.Length; i++)
            {
                received[i] = (reader.UInt16(), reader.Raw(suite.KemChunkSize));
            }

            exchange._received = received;
            return exchange;
        }

        private KemMessage NextChunk(KemMessageKind kind, byte[] data)
        {
            ushort number = _nextChunk;
            _nextChunk = unchecked((ushort)(number + 1));
            return new KemMessage(kind, number, ErasureCode.Encode(data, _suite.KemChunkSize, number));
        }

        /// <summary>Keeps a chunk, and returns the whole value when there are enough of them.</summary>
        private byte[]? Collect(KemMessage message, int size)
        {
            if (_received.Any(chunk => chunk.Number == message.Number))
            {
                return null;
            }

            _received = [.. _received, (message.Number, message.Chunk)];
            if (_received.Count < ErasureCode.RequiredChunks(size, _suite.KemChunkSize))
            {
                return null;
            }

            byte[] value = ErasureCode.Decode(_received, size, _suite.KemChunkSize);
            _received = [];
            return value;
        }

        private void StartEpoch(bool confirmed)
        {
            Epoch++;
            _confirmed = confirmed;
            _nextChunk = 0;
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
