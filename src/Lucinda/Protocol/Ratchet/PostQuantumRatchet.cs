// <copyright file="PostQuantumRatchet.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Ratchet
{
    /// <summary>The header fields of the post-quantum ratchet.</summary>
    internal readonly record struct PostQuantumHeader(uint Epoch, uint PreviousSent, uint Number, KemMessage Exchange);

    /// <summary>
    /// The Sparse Post-Quantum Ratchet (section 5 of the Double Ratchet specification), with the variant of
    /// section 5.7 that deletes chains as soon as a newer epoch is in use.
    /// </summary>
    internal sealed class PostQuantumRatchet
    {
        private const int MaxChains = 3;
        private readonly SuiteContext _suite;
        private readonly bool _isInitiator;
        private readonly KemExchange _exchange;
        private readonly SortedDictionary<uint, Chain> _sending = [];
        private readonly SortedDictionary<uint, Chain> _receiving = [];
        private byte[] _rootKey;
        private uint _sendingEpoch;
        private uint _receivingEpoch;
        private uint _previousSent;
        private SkippedKeys _skipped = new();

        private PostQuantumRatchet(SuiteContext suite, bool isInitiator, KemExchange exchange, byte[] rootKey)
        {
            _suite = suite;
            _isInitiator = isInitiator;
            _exchange = exchange;
            _rootKey = rootKey;
        }

        /// <summary>Gets the number of completed post-quantum key exchanges.</summary>
        public uint Epoch => _exchange.Epoch;

        public object SkippedContent => _skipped.Content;

        public static PostQuantumRatchet Create(SuiteContext suite, bool isInitiator, byte[] sharedKey)
        {
            byte[][] keys = Kdf.SplitKeys(Kdf.Hkdf(sharedKey, null, suite.Label("post-quantum-start"), 3 * Kdf.KeySize));
            PostQuantumRatchet ratchet = new(suite, isInitiator, new KemExchange(suite, isInitiator), keys[0]);
            ratchet.AddChains(0, keys);
            return ratchet;
        }

        public PostQuantumRatchet Clone()
        {
            PostQuantumRatchet clone = new(_suite, _isInitiator, _exchange.Clone(), _rootKey)
            {
                _sendingEpoch = _sendingEpoch,
                _receivingEpoch = _receivingEpoch,
                _previousSent = _previousSent,
                _skipped = _skipped.Clone(),
            };
            foreach (KeyValuePair<uint, Chain> pair in _sending)
            {
                clone._sending.Add(pair.Key, pair.Value with { IsOwned = false });
            }

            foreach (KeyValuePair<uint, Chain> pair in _receiving)
            {
                clone._receiving.Add(pair.Key, pair.Value with { IsOwned = false });
            }

            return clone;
        }

        /// <summary>SCKARatchetSendKey.</summary>
        public (PostQuantumHeader Header, byte[] MessageKey) NextSend()
        {
            (KemMessage exchange, byte[]? epochKey) = _exchange.Send();
            if (epochKey != null)
            {
                Advance(epochKey);
            }

            uint epoch = _exchange.SendingEpoch;
            if (epoch > _sendingEpoch)
            {
                // Seal the previous chain. The receiver learns its length from the header.
                _previousSent = _sending[_sendingEpoch].Next;
                RemoveChain(_sending, _sendingEpoch);
                _sendingEpoch = epoch;
            }

            uint number = _sending[epoch].Next;
            byte[] messageKey = AdvanceChain(_sending, epoch);
            return (new PostQuantumHeader(epoch, _previousSent, number, exchange), messageKey);
        }

        /// <summary>SCKARatchetReceiveKey.</summary>
        public byte[] Receive(PostQuantumHeader header, RatchetLimits limits)
        {
            byte[]? epochKey = _exchange.Receive(header.Epoch, header.Exchange);
            if (epochKey != null)
            {
                Advance(epochKey);
            }

            if (header.Epoch > _receivingEpoch)
            {
                if (header.Epoch != _receivingEpoch + 1)
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "A post-quantum epoch was left out.");
                }

                SkipTo(_receivingEpoch, header.PreviousSent, limits);
                RemoveChain(_receiving, _receivingEpoch);
                _receivingEpoch = header.Epoch;
            }

            if (header.Epoch < _receivingEpoch || header.Number < _receiving[header.Epoch].Next)
            {
                return _skipped.Take(ChainId(header.Epoch), header.Number, limits.OldestAllowed)
                    ?? throw new ProtocolException(CryptoErrorCode.DuplicateMessage, "The message was already received, or its key has expired.");
            }

            SkipTo(header.Epoch, header.Number, limits);
            return AdvanceChain(_receiving, header.Epoch);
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
            IEnumerable<byte[]?> secrets = _sending.Values
                .Concat(_receiving.Values)
                .Select(chain => (byte[]?)chain.Key)
                .Append(_rootKey)
                .Concat(_exchange.Secrets());
            return includeSkipped ? secrets.Concat(_skipped.Secrets()) : secrets;
        }

        public void Write(WireWriter writer)
        {
            writer.Bool(_isInitiator).Vector(_rootKey).UInt32(_sendingEpoch).UInt32(_receivingEpoch).UInt32(_previousSent);
            _exchange.Write(writer);
            WriteChains(writer, _sending);
            WriteChains(writer, _receiving);
            _skipped.Write(writer);
        }

        public static PostQuantumRatchet Read(SuiteContext suite, WireReader reader)
        {
            bool isInitiator = reader.Bool();
            byte[] rootKey = reader.Vector();
            uint sendingEpoch = reader.UInt32();
            uint receivingEpoch = reader.UInt32();
            uint previousSent = reader.UInt32();
            PostQuantumRatchet ratchet = new(suite, isInitiator, KemExchange.Read(suite, reader), rootKey)
            {
                _sendingEpoch = sendingEpoch,
                _receivingEpoch = receivingEpoch,
                _previousSent = previousSent,
            };
            ReadChains(reader, ratchet._sending);
            ReadChains(reader, ratchet._receiving);
            ratchet._skipped = SkippedKeys.Read(reader);
            return ratchet;
        }

        private static void WriteChains(WireWriter writer, SortedDictionary<uint, Chain> chains)
        {
            writer.Byte((byte)chains.Count);
            foreach (KeyValuePair<uint, Chain> pair in chains)
            {
                writer.UInt32(pair.Key).Vector(pair.Value.Key).UInt32(pair.Value.Next);
            }
        }

        private static void ReadChains(WireReader reader, SortedDictionary<uint, Chain> chains)
        {
            int count = reader.Byte();
            if (count > MaxChains)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidFormat, "Too many chains.");
            }

            for (int i = 0; i < count; i++)
            {
                if (!chains.TryAdd(reader.UInt32(), new Chain(reader.Vector(), reader.UInt32(), false)))
                {
                    throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The session contains an epoch twice.");
                }
            }
        }

        private static byte[] ChainId(uint epoch)
        {
            return [(byte)(epoch >> 24), (byte)(epoch >> 16), (byte)(epoch >> 8), (byte)epoch];
        }

        /// <summary>Mixes the key of a new epoch into the root key and creates the chains of the epoch.</summary>
        private void Advance(byte[] epochKey)
        {
            byte[][] keys = Kdf.SplitKeys(Kdf.Hkdf(epochKey, _rootKey, _suite.Label("post-quantum-root"), 3 * Kdf.KeySize));
            CryptoHelpers.SecureClear(epochKey);
            _rootKey = keys[0];
            AddChains(_exchange.Epoch, keys);
        }

        private void AddChains(uint epoch, byte[][] keys)
        {
            // keys[1] is the chain from the initiator to the responder, keys[2] the other direction.
            _sending[epoch] = new Chain(_isInitiator ? keys[1] : keys[2], 0, true);
            _receiving[epoch] = new Chain(_isInitiator ? keys[2] : keys[1], 0, true);
        }

        /// <summary>KDF_SCKA_CK.</summary>
        private (byte[] ChainKey, byte[] MessageKey) ChainKdf(byte[] chainKey, uint counter)
        {
            using WireWriter info = new();
            byte[][] keys = Kdf.SplitKeys(
                Kdf.Hkdf(Kdf.RequireKey(chainKey), null, info.Text(_suite.Label("post-quantum-chain")).UInt32(counter).ToArray(), 2 * Kdf.KeySize));
            return (keys[0], keys[1]);
        }

        private void SkipTo(uint epoch, uint until, RatchetLimits limits)
        {
            byte[] chainId = ChainId(epoch);
            SkippedKeys.Skip(
                _receiving[epoch].Next,
                until,
                limits.MaxSkip,
                () => AdvanceChain(_receiving, epoch),
                (number, messageKey) => _skipped.Add(chainId, number, messageKey, limits.Now));
        }

        private byte[] AdvanceChain(SortedDictionary<uint, Chain> chains, uint epoch)
        {
            Chain chain = chains[epoch];
            (byte[] next, byte[] messageKey) = ChainKdf(chain.Key, chain.Next);
            RemoveChain(chains, epoch);
            chains.Add(epoch, new Chain(next, chain.Next + 1, true));
            return messageKey;
        }

        private static void RemoveChain(SortedDictionary<uint, Chain> chains, uint epoch)
        {
            // A key from before the clone is wiped when the original is.
            if (chains.Remove(epoch, out Chain chain) && chain.IsOwned)
            {
                CryptoHelpers.SecureClear(chain.Key);
            }
        }

        /// <summary>A chain. It is owned when this instance created the key, so no other clone can use it.</summary>
        private readonly record struct Chain(byte[] Key, uint Next, bool IsOwned);
    }
}
#endif
