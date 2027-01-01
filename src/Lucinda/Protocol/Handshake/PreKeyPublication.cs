// <copyright file="PreKeyPublication.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Providers;
using Lucinda.Utilities;

namespace Lucinda.Protocol.Handshake
{
    /// <summary>
    /// The public pre-keys that a user uploads to a server. The server calls <see cref="TakeBundle"/> for every
    /// contact who wants to start a session, so no one-time pre-key is given out twice.
    /// </summary>
    /// <remarks>
    /// The class is thread-safe within one process. A server with several instances has to store the
    /// publication in a place where taking a bundle is atomic.
    /// </remarks>
    public sealed class PreKeyPublication
    {
        private const int MaxKeySize = 8192;
        private readonly object _lock = new();
        private readonly byte[] _agreementKey;
        private readonly byte[] _signingKey;
        private readonly Queue<PublicPreKey> _oneTimePreKeys;
        private byte[] _storeId;
        private PublicPreKey _signedPreKey;

        // One-time pre-keys up to this ID were added before. Some of them may have been given away already.
        private long _highestOneTimeId;

        internal PreKeyPublication(
            CipherSuite suite,
            byte[] agreementKey,
            byte[] signingKey,
            byte[] storeId,
            PublicPreKey signedPreKey,
            IEnumerable<PublicPreKey> oneTimePreKeys)
        {
            Suite = suite;
            _agreementKey = agreementKey;
            _signingKey = signingKey;
            _storeId = storeId;
            _signedPreKey = signedPreKey;
            _oneTimePreKeys = new Queue<PublicPreKey>(oneTimePreKeys);
            _highestOneTimeId = _oneTimePreKeys.Select(key => key.Id).DefaultIfEmpty().Max();
        }

        internal PublicIdentity GetIdentity(SuiteContext suite)
        {
            return PublicIdentity.FromKeys(suite, _agreementKey, _signingKey);
        }

        internal byte[] SigningKey => _signingKey;

        /// <summary>Gets the cipher suite of all keys.</summary>
        public CipherSuite Suite { get; }

        /// <summary>
        /// Gets the number of one-time pre-keys that are left. The user should upload a new publication before
        /// it reaches zero.
        /// </summary>
        public int RemainingOneTimePreKeys
        {
            get
            {
                lock (_lock)
                {
                    return _oneTimePreKeys.Count;
                }
            }
        }

        /// <summary>
        /// Removes one one-time pre-key and returns a bundle with it. When none is left, the bundle has only the
        /// signed pre-key.
        /// </summary>
        /// <returns>A bundle for exactly one contact.</returns>
        public PreKeyBundle TakeBundle()
        {
            lock (_lock)
            {
                _oneTimePreKeys.TryDequeue(out PublicPreKey? oneTimePreKey);
                return new PreKeyBundle(Suite, _agreementKey, _signingKey, _signedPreKey, oneTimePreKey);
            }
        }

        /// <summary>
        /// Adds a newer publication of the same user: takes over its signed pre-key and appends its one-time pre-keys. Keys that
        /// were added before are ignored, so an upload can be repeated. When the user has imported the identity on a new device, the pre-keys of
        /// the old one are dropped, because nobody can use them any more.
        /// </summary>
        /// <param name="newer">The newer publication.</param>
        /// <returns>
        /// <c>true</c>, <c>false</c> when the publication contains nothing new, or a failure when it belongs to another identity.
        /// </returns>
        public CryptoResult<bool> Merge(PreKeyPublication newer)
        {
            if (newer == null || ReferenceEquals(newer, this))
            {
                return CryptoResult<bool>.Failure("Another publication is required.", CryptoErrorCode.InvalidArgument);
            }

            if (newer.Suite != Suite
                || !CryptoHelpers.ConstantTimeEquals(newer._agreementKey, _agreementKey)
                || !CryptoHelpers.ConstantTimeEquals(newer._signingKey, _signingKey))
            {
                return CryptoResult<bool>.Failure("The publication belongs to another identity.", CryptoErrorCode.IdentityChanged);
            }

            byte[] storeId;
            PublicPreKey signedPreKey;
            PublicPreKey[] oneTimePreKeys;
            lock (newer._lock)
            {
                storeId = newer._storeId;
                signedPreKey = newer._signedPreKey;
                oneTimePreKeys = [.. newer._oneTimePreKeys];
            }

            bool changed = false;
            lock (_lock)
            {
                if (!CryptoHelpers.ConstantTimeEquals(storeId, _storeId))
                {
                    if (signedPreKey.Id <= _signedPreKey.Id)
                    {
                        // A late upload of the old device.
                        return CryptoResult<bool>.Success(false);
                    }

                    _storeId = storeId;
                    _oneTimePreKeys.Clear();
                }

                if (signedPreKey.Id > _signedPreKey.Id)
                {
                    _signedPreKey = signedPreKey;
                    changed = true;
                }

                foreach (PublicPreKey key in oneTimePreKeys.Where(key => key.Id > _highestOneTimeId).OrderBy(key => key.Id))
                {
                    _oneTimePreKeys.Enqueue(key);
                    _highestOneTimeId = key.Id;
                    changed = true;
                }
            }

            return CryptoResult<bool>.Success(changed);
        }

        /// <summary>Serializes the publication. It contains only public keys.</summary>
        /// <returns>The serialized publication.</returns>
        public byte[] ToBytes()
        {
            lock (_lock)
            {
                using WireWriter writer = new();
                writer.Byte(SuiteContext.FormatVersion).UInt16((ushort)Suite).Vector(_agreementKey).Vector(_signingKey).Vector(_storeId);
                _signedPreKey.Write(writer);
                writer.Int64(_highestOneTimeId).UInt32((uint)_oneTimePreKeys.Count);
                foreach (PublicPreKey key in _oneTimePreKeys)
                {
                    key.Write(writer);
                }

                return writer.ToArray();
            }
        }

        /// <summary>Reads a serialized publication.</summary>
        /// <param name="data">The serialized publication.</param>
        /// <returns>The publication, or a failure when the data is malformed.</returns>
        public static CryptoResult<PreKeyPublication> FromBytes(byte[] data)
        {
            return data == null
                ? CryptoResult<PreKeyPublication>.Failure("Data cannot be null.", CryptoErrorCode.InvalidArgument)
                : Guarded.Run("Reading the pre-key publication", () =>
                {
                    WireReader reader = new(data);
                    CipherSuite suite = SuiteContext.ReadSuite(reader);
                    byte[] agreementKey = reader.Vector(MaxKeySize);
                    byte[] signingKey = reader.Vector(MaxKeySize);
                    byte[] storeId = reader.Vector(16);
                    PublicPreKey signedPreKey = PublicPreKey.Read(reader);
                    long highestOneTimeId = reader.Int64();
                    PublicPreKey[] oneTimePreKeys = new PublicPreKey[reader.Count(PublicPreKey.MinEncodedSize)];
                    long previousId = 0;
                    for (int i = 0; i < oneTimePreKeys.Length; i++)
                    {
                        oneTimePreKeys[i] = PublicPreKey.Read(reader);
                        if (oneTimePreKeys[i].Id <= previousId || oneTimePreKeys[i].Id > highestOneTimeId)
                        {
                            throw new ProtocolException(CryptoErrorCode.InvalidFormat, "The one-time pre-keys are not in order.");
                        }

                        previousId = oneTimePreKeys[i].Id;
                    }

                    reader.End();
                    return new PreKeyPublication(suite, agreementKey, signingKey, storeId, signedPreKey, oneTimePreKeys) { _highestOneTimeId = highestOneTimeId };
                });
        }
    }
}
#endif
