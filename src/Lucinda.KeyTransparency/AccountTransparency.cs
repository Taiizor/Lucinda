// <copyright file="AccountTransparency.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Internal;
using Lucinda.Protocol.Accounts;
using Lucinda.Utilities;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// Connects a log with <see cref="AccountMessaging"/>: the label is the name of a user, and the value identifies the account. Users then do not have to compare safety numbers.
    /// </summary>
    public static class AccountTransparency
    {
        private const byte ValueVersion = 1;

        /// <summary>
        /// Returns the value that the owner of an account publishes with <see cref="TransparencyClient.CreateUpdateRequest"/>. It only changes when the user creates a new account, and not with
        /// every new device.
        /// </summary>
        /// <param name="devices">The own device list, from <see cref="AccountMessaging.GetDeviceList"/>.</param>
        public static byte[] GetTransparencyValue(this DeviceList devices)
        {
            ArgumentNullException.ThrowIfNull(devices);
            return [ValueVersion, .. devices.GetAccountFingerprint()];
        }

        /// <summary>
        /// Sets the devices of a contact if they belong to the account that the log has proven, and if the owner of the account goes by this name. The log alone does not show the second part:
        /// everybody can publish the public value of somebody else under the own name.
        /// </summary>
        /// <param name="account">The account of the local user.</param>
        /// <param name="contact">The name of the contact, which must be the label of the search or of the credential.</param>
        /// <param name="devices">The device list from the server.</param>
        /// <param name="claim">The result of <see cref="AccountMessaging.ClaimName"/> from the server.</param>
        /// <param name="provenValue">The <see cref="TransparencySearchResult.Value"/> or the <see cref="TransparencyCredential.Value"/>.</param>
        /// <returns>
        /// The result of <see cref="AccountMessaging.SetDevices(string?, DeviceList)"/>. An error with <see cref="CryptoErrorCode.AuthenticationFailed"/> means that the server has sent the devices of another account
        /// than the log contains, or that the account does not go by this name. An error with <see cref="CryptoErrorCode.IdentityChanged"/> means that the contact really has a new account; the application should tell the user.
        /// </returns>
        public static CryptoResult<bool> SetProvenDevices(this AccountMessaging account, string contact, DeviceList devices, NameClaim claim, byte[] provenValue)
        {
            ArgumentNullException.ThrowIfNull(account);
            CryptoResult<bool> isProven = Operation.Run(() =>
            {
                Operation.Required(contact);
                return CryptoHelpers.ConstantTimeEquals(Operation.Required(devices).GetTransparencyValue(), Operation.Required(provenValue))
                    ? true
                    : throw TransparencyException.Invalid("The devices belong to another account than the log contains for this contact.");
            });
            return isProven.IsSuccess ? account.SetDevices(contact, devices, claim) : isProven;
        }
    }
}
