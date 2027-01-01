// <copyright file="SecureMessaging.Async.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;
using Lucinda.Protocol;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;

namespace Lucinda
{
    /// <content>
    /// The methods for storages that take a while. They run the same code as the synchronous ones.
    /// </content>
    public sealed partial class SecureMessaging
    {
        /// <summary>
        /// Creates an instance for options with an <see cref="SecureMessagingOptions.AsyncSessionStorage"/>. When the storage has content, the
        /// identity, the pre-keys and the sessions are loaded from it. Afterwards use the methods whose names end with Async.
        /// </summary>
        /// <param name="options">The options. Later changes to them have no effect.</param>
        /// <returns>The instance.</returns>
        /// <exception cref="ArgumentException">An option has an invalid value.</exception>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        /// <exception cref="InvalidOperationException">The storage cannot be read, or the storage key is wrong.</exception>
        public static async Task<SecureMessaging> OpenAsync(SecureMessagingOptions options)
        {
            SecureMessagingOptions prepared = Prepare(options);
            if (prepared.AsyncSessionStorage == null)
            {
                return new SecureMessaging(prepared);
            }

            SecureMessaging messaging = new(prepared, isAsync: true);
            await messaging.Open(prepared.AsyncSessionStorage).ConfigureAwait(false);
            return messaging;
        }

        private static SecureMessagingOptions Prepare(SecureMessagingOptions options)
        {
            ArgumentNullException.ThrowIfNull(options);
            options.Validate();
            return options.Clone();
        }

        private async ValueTask Open(IAsyncSessionStorage storage)
        {
            try
            {
                _storage = await SealedStorage.Open(storage, _suite.Cipher, _options.StorageKey!).ConfigureAwait(false);
                await Load(_storage).ConfigureAwait(false);
            }
            catch (ProtocolException ex)
            {
                throw new InvalidOperationException(ex.Message, ex);
            }
        }

        /// <inheritdoc cref="CreateIdentity()"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> CreateIdentityAsync(CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the identity", () => CreateIdentityCore(), cancellationToken);
        }

        /// <inheritdoc cref="ImportIdentity(byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ImportIdentityAsync(byte[] identity, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Importing the identity", () => ImportIdentityCore(identity), cancellationToken);
        }

        /// <inheritdoc cref="CreatePreKeyBundle()"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<PreKeyBundle>> CreatePreKeyBundleAsync(CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the pre-key bundle", () => CreatePreKeyBundleCore(), cancellationToken);
        }

        /// <inheritdoc cref="CreatePreKeyPublication(int?)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<PreKeyPublication>> CreatePreKeyPublicationAsync(int? oneTimePreKeyCount = null, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the pre-key publication", () => CreatePreKeyPublicationCore(oneTimePreKeyCount), cancellationToken);
        }

        /// <inheritdoc cref="RotateSignedPreKey()"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> RotateSignedPreKeyAsync(CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Rotating the signed pre-key", () => RotateSignedPreKeyCore(), cancellationToken);
        }

        /// <inheritdoc cref="InitializeSession(string, PreKeyBundle)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> InitializeSessionAsync(string peerId, PreKeyBundle bundle, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Starting the session", () => InitializeSessionCore(peerId, bundle), cancellationToken);
        }

        /// <inheritdoc cref="SendGroupKey(string, GroupSession)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> SendGroupKeyAsync(string peerId, GroupSession group, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Encrypting the group key", () => SendGroupKeyCore(peerId, group), cancellationToken);
        }

        /// <inheritdoc cref="DeleteSession(string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> DeleteSessionAsync(string peerId, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Deleting the session", () => DeleteSessionCore(peerId), cancellationToken);
        }

        /// <inheritdoc cref="ForgetPeer(string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ForgetPeerAsync(string peerId, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Forgetting the peer", () => ForgetPeerCore(peerId), cancellationToken);
        }

        /// <inheritdoc cref="VerifySafetyNumber(string, string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> VerifySafetyNumberAsync(string peerId, string safetyNumber, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Verifying the safety number", () => VerifySafetyNumberCore(peerId, safetyNumber), cancellationToken);
        }

        /// <inheritdoc cref="AcceptNewIdentity(string, string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> AcceptNewIdentityAsync(string peerId, string safetyNumber, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Accepting the identity", () => AcceptNewIdentityCore(peerId, safetyNumber), cancellationToken);
        }

        /// <inheritdoc cref="SendMessage(string, string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> SendMessageAsync(string peerId, string message, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Encrypting the message", () => SendText(peerId, message), cancellationToken);
        }

        /// <inheritdoc cref="SendMessage(string, byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> SendMessageAsync(string peerId, byte[] data, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Encrypting the message", () => Send(peerId, ContentKind.Application, data), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveMessage(string, byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<string>> ReceiveMessageAsync(string peerId, byte[] message, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveText(peerId, message), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveData(string, byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> ReceiveDataAsync(string peerId, byte[] message, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => Receive(peerId, message, ReturnData), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveData(string, byte[], Action{byte[]})"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ReceiveDataAsync(string peerId, byte[] message, Func<byte[], Task> store, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveDataCore(peerId, message, store), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveSealed(byte[], Func{string, GroupSession?}?)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<SealedMessage>> ReceiveSealedAsync(byte[] message, Func<string, GroupSession?>? findGroup = null, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveSealedCore(message, findGroup), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveSealed(byte[], Action{SealedMessage})"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ReceiveSealedAsync(byte[] message, Func<SealedMessage, Task> store, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveSealedCore(message, store), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveGroupKey(string, byte[], GroupSession)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ReceiveGroupKeyAsync(string peerId, byte[] message, GroupSession group, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the group key", () => ReceiveGroupKeyCore(peerId, message, group), cancellationToken);
        }

        /// <inheritdoc cref="ReceiveGroupKey(string, byte[], GroupSession, Action)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ReceiveGroupKeyAsync(string peerId, byte[] message, GroupSession group, Func<Task> storeGroup, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the group key", () => ReceiveGroupKeyCore(peerId, message, group, storeGroup), cancellationToken);
        }
    }
}
#endif
