// <copyright file="AccountMessage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Protocol.Accounts;

namespace Lucinda
{
    /// <summary>A device of a contact, or another device of the local user.</summary>
    /// <param name="Contact">The name of the contact, or <c>null</c> for the local user.</param>
    /// <param name="DeviceId">The number of the device.</param>
    public sealed record AccountDevice(string? Contact, uint DeviceId);

    /// <summary>An encrypted message for one device.</summary>
    /// <param name="Recipient">The device that can decrypt it.</param>
    /// <param name="Message">The message to transport.</param>
    public sealed record DeviceMessage(AccountDevice Recipient, byte[] Message);

    /// <summary>The result of sending something to all devices.</summary>
    /// <param name="Messages">The messages to transport.</param>
    /// <param name="DevicesWithoutSession">
    /// The devices that get nothing, because there is no session with them. Get a bundle for each of them from the server, call
    /// <see cref="AccountMessaging.InitializeSession"/>, and send again if they must not miss the message.
    /// </param>
    public sealed record AccountSendResult(IReadOnlyList<DeviceMessage> Messages, IReadOnlyList<AccountDevice> DevicesWithoutSession);

    /// <summary>A decrypted message from a device of a contact, or from another device of the local user.</summary>
    /// <param name="Sender">The device that sent the message.</param>
    /// <param name="Data">The data. It is empty when the message contained a sender key.</param>
    /// <param name="SentTo">For a copy from another own device: the contact to whom the local user sent the message.</param>
    /// <param name="GroupId">The group whose sender key the message contained, or <c>null</c>.</param>
    /// <param name="DevicesChanged">
    /// Whether the devices of the sender have changed. Call <see cref="AccountMessaging.UpdateGroup"/> for the common groups in this case. After a failure of the storage a change can be reported twice, but it is never left out.
    /// </param>
    public sealed record AccountMessage(AccountDevice Sender, byte[] Data, string? SentTo, string? GroupId, bool DevicesChanged)
    {
        /// <summary>
        /// Gets a value indicating whether the other own device sent the message to another account than the one that this device knows as <see cref="SentTo"/>. One of the
        /// two devices has a wrong account, or an old one. Tell the user, who has to compare the safety number on both devices.
        /// </summary>
        public bool SentToAnotherAccount { get; init; }

        /// <summary>
        /// Gets a value indicating whether the list of the own devices has changed. Call <see cref="AccountMessaging.UpdateGroup"/> for all groups, and upload
        /// <see cref="AccountMessaging.GetDeviceList"/>. The news can also come from a contact who has a newer list than this device: the server has hidden it then, or not delivered it yet.
        /// </summary>
        public bool OwnDevicesChanged { get; init; }
    }

    /// <summary>What is known about the sender of a message between accounts.</summary>
    /// <param name="Sender">The device, when the account is known.</param>
    /// <param name="CertifiedName">The name that a trusted server has certified in the message, or <c>null</c>.</param>
    /// <param name="Devices">
    /// The device list in the message, if there is one, or the latest one that is known of an account without a name. It is <c>null</c> when the server has certified a newer one. To accept an unknown
    /// account, choose a name, and pass the list of the <b>server</b> to <see cref="AccountMessaging.SetDevices(string?, DeviceList)"/>. Only use this one when the server has none: a device that was
    /// removed from the account would send a list from before.
    /// </param>
    public sealed record AccountSender(AccountDevice? Sender, string? CertifiedName, DeviceList? Devices);
}
#endif
