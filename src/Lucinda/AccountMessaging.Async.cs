// <copyright file="AccountMessaging.Async.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;

namespace Lucinda
{
    /// <content>
    /// The methods for storages that take a while. They run the same code as the synchronous ones.
    /// </content>
    public sealed partial class AccountMessaging
    {
        /// <summary>
        /// Creates an instance for options with an <see cref="SecureMessagingOptions.AsyncSessionStorage"/>. When the storage has content,
        /// everything is loaded from it. Afterwards use the methods whose names end with Async.
        /// </summary>
        /// <param name="options">The options. Later changes to them have no effect.</param>
        /// <returns>The instance.</returns>
        /// <exception cref="ArgumentException">An option has an invalid value.</exception>
        /// <exception cref="PlatformNotSupportedException">An algorithm of the cipher suite is not available.</exception>
        /// <exception cref="InvalidOperationException">The storage cannot be read, or the storage key is wrong.</exception>
        public static async Task<AccountMessaging> OpenAsync(SecureMessagingOptions options)
        {
            SecureMessaging messaging = await SecureMessaging.OpenAsync(options).ConfigureAwait(false);
            AccountMessaging account = new(options, messaging, options.AsyncSessionStorage != null);
            await account.Load().ConfigureAwait(false);
            return account;
        }

        /// <inheritdoc cref="CreateAccount()"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> CreateAccountAsync(CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the account", () => CreateAccountCore(), cancellationToken);
        }

        /// <inheritdoc cref="CreateLinkRequest()"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> CreateLinkRequestAsync(CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the link request", () => CreateLinkRequestCore(), cancellationToken);
        }

        /// <inheritdoc cref="AddDevice(byte[], bool)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<byte[]>> AddDeviceAsync(byte[] linkRequest, bool canManageDevices = false, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Adding the device", () => AddDeviceCore(linkRequest, canManageDevices), cancellationToken);
        }

        /// <inheritdoc cref="CompleteLink(byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> CompleteLinkAsync(byte[] linkResponse, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Linking the device", () => CompleteLinkCore(linkResponse), cancellationToken);
        }

        /// <inheritdoc cref="RemoveDevice(uint)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> RemoveDeviceAsync(uint deviceId, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Removing the device", () => RemoveDeviceCore(deviceId), cancellationToken);
        }

        /// <inheritdoc cref="SetDevices(string?, DeviceList)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> SetDevicesAsync(string? contact, DeviceList devices, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Setting the devices", () => SetDevicesCore(contact, devices), cancellationToken);
        }

        /// <inheritdoc cref="SetDevices(string, DeviceList, NameClaim)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> SetDevicesAsync(string contact, DeviceList devices, NameClaim claim, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Setting the devices", () => SetDevicesCore(contact, devices, claim), cancellationToken);
        }

        /// <inheritdoc cref="InitializeSession(string?, uint, PreKeyBundle)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> InitializeSessionAsync(string? contact, uint deviceId, PreKeyBundle bundle, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Starting the session", () => InitializeSessionCore(contact, deviceId, bundle), cancellationToken);
        }

        /// <inheritdoc cref="RemoveContact(string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> RemoveContactAsync(string contact, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Removing the contact", () => RemoveContactCore(contact), cancellationToken);
        }

        /// <inheritdoc cref="VerifySafetyNumber(string, string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> VerifySafetyNumberAsync(string contact, string safetyNumber, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Comparing the safety number", () => VerifySafetyNumberCore(contact, safetyNumber), cancellationToken);
        }

        /// <inheritdoc cref="AcceptNewAccount(string, string)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> AcceptNewAccountAsync(string contact, string safetyNumber, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Accepting the new account", () => AcceptNewAccountCore(contact, safetyNumber), cancellationToken);
        }

        /// <inheritdoc cref="Send(string?, byte[])"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<AccountSendResult>> SendAsync(string? contact, byte[] data, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Encrypting the message", () => SendCore(contact, data), cancellationToken);
        }

        /// <inheritdoc cref="SendGroupKey(GroupSession)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<AccountSendResult>> SendGroupKeyAsync(GroupSession group, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Encrypting the group key", () => SendGroupKeyCore(group), cancellationToken);
        }

        /// <inheritdoc cref="CreatePreKeyPublication(int?)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<PreKeyPublication>> CreatePreKeyPublicationAsync(int? oneTimePreKeyCount = null, CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Creating the pre-key publication", () => CreatePreKeyPublicationCore(oneTimePreKeyCount), cancellationToken);
        }

        /// <inheritdoc cref="Receive(byte[], Func{string, GroupSession?}?)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<AccountMessage>> ReceiveAsync(
            byte[] message,
            Func<string, GroupSession?>? findGroup = null,
            CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveCore(message, null, findGroup), cancellationToken);
        }

        /// <inheritdoc cref="Receive(byte[], Action{AccountMessage}, Func{string, GroupSession?}?)"/>
        /// <remarks>The token cancels the wait for other operations. An operation that has started always runs to its end.</remarks>
        public Task<CryptoResult<bool>> ReceiveAsync(
            byte[] message,
            Func<AccountMessage, Task> store,
            Func<string, GroupSession?>? findGroup = null,
            CancellationToken cancellationToken = default)
        {
            return _gate.RunAsync("Decrypting the message", () => ReceiveAndStore(message, store, findGroup), cancellationToken);
        }
    }
}
#endif
