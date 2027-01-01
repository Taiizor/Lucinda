// <copyright file="DeviceAddress.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using System.Globalization;

namespace Lucinda.Protocol.Accounts
{
    /// <summary>
    /// The name of a device that is the same for everybody. It starts with a part of the digest of the account, because every user can call an
    /// account differently.
    /// </summary>
    internal readonly record struct DeviceAddress(string Account, uint DeviceId)
    {
        private const int AccountSize = 16;

        public static DeviceAddress Create(byte[] accountDigest, uint deviceId)
        {
            return new DeviceAddress(AccountOf(accountDigest), deviceId);
        }

        public static string AccountOf(byte[] accountDigest)
        {
            return Convert.ToHexString(accountDigest, 0, AccountSize).ToLowerInvariant();
        }

        public static DeviceAddress? Parse(string? value)
        {
            int separator = value?.IndexOf('-', StringComparison.Ordinal) ?? -1;
            return separator == 2 * AccountSize
                && uint.TryParse(value.AsSpan(separator + 1), NumberStyles.None, CultureInfo.InvariantCulture, out uint deviceId)
                ? new DeviceAddress(value![..separator], deviceId)
                : null;
        }

        public override string ToString()
        {
            return string.Create(CultureInfo.InvariantCulture, $"{Account}-{DeviceId}");
        }
    }
}
#endif
