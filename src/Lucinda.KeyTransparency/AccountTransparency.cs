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
        /// <param name="contact">The name of the contact. It has to be the label of the search.</param>
        /// <param name="devices">The device list from the server.</param>
        /// <param name="claim">The result of <see cref="AccountMessaging.ClaimName"/> from the server.</param>
        /// <param name="proof">The result of the search.</param>
        /// <returns>
        /// The result of <see cref="AccountMessaging.SetDevices(string?, DeviceList)"/>. An error with <see cref="CryptoErrorCode.AuthenticationFailed"/> means that the server has sent the devices of another account
        /// than the log contains, that the proof is for another name, or that the account does not go by this name. An error with <see cref="CryptoErrorCode.IdentityChanged"/> means that the contact really has a new account; the application should tell the user.
        /// </returns>
        /// <remarks>
        /// The log only knows the account, and not its devices. A server can still give a new contact an old list with a device that was removed since then. The next message of the contact
        /// corrects that.
        /// </remarks>
        public static CryptoResult<bool> SetProvenDevices(this AccountMessaging account, string contact, DeviceList devices, NameClaim claim, TransparencySearchResult proof)
        {
            return SetProvenDevices(account, contact, devices, claim, Operation.Run(() => (Operation.Required(proof).Label, proof.Value)));
        }

        /// <param name="account">The account of the local user.</param>
        /// <param name="contact">The name of the contact. It has to be the label of the credential: everybody can send a valid credential for the own name.</param>
        /// <param name="devices">The device list from the contact or from the server.</param>
        /// <param name="claim">The result of <see cref="AccountMessaging.ClaimName"/> of the contact.</param>
        /// <param name="proof">
        /// The verified credential. When it is not <see cref="TransparencyCredential.IsConfirmed"/>, the devices are set nevertheless, and
        /// <see cref="TransparencyClient.PendingCredentials"/> tells later whether the log was honest.
        /// </param>
        /// <inheritdoc cref="SetProvenDevices(AccountMessaging, string, DeviceList, NameClaim, TransparencySearchResult)"/>
        public static CryptoResult<bool> SetProvenDevices(this AccountMessaging account, string contact, DeviceList devices, NameClaim claim, TransparencyCredential proof)
        {
            return SetProvenDevices(account, contact, devices, claim, Operation.Run(() => (Operation.Required(proof).Label, proof.Value)));
        }

        private static CryptoResult<bool> SetProvenDevices(AccountMessaging account, string contact, DeviceList devices, NameClaim claim, CryptoResult<(string Label, byte[] Value)> proof)
        {
            ArgumentNullException.ThrowIfNull(account);
            CryptoResult<bool> isProven = Operation.Run(() =>
            {
                if (proof.IsFailure)
                {
                    throw new TransparencyException(proof.ErrorCode, proof.Error);
                }

                if (Operation.Required(contact) != proof.Value.Label)
                {
                    throw TransparencyException.Invalid($"The proof is for '{proof.Value.Label}', and not for this contact.");
                }

                return CryptoHelpers.ConstantTimeEquals(Operation.Required(devices).GetTransparencyValue(), proof.Value.Value)
                    ? true
                    : throw TransparencyException.Invalid("The devices belong to another account than the log contains for this contact.");
            });
            return isProven.IsSuccess ? account.SetDevices(contact, devices, claim) : isProven;
        }
    }
}
