// <copyright file="TransparencyException.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;

namespace Lucinda.KeyTransparency.Internal
{
    /// <summary>Carries an error code through internal code. Every public method converts it to a <see cref="CryptoResult{T}"/>.</summary>
    internal sealed class TransparencyException(CryptoErrorCode code, string message) : Exception(message)
    {
        public CryptoErrorCode Code { get; } = code;

        /// <summary>The data does not have the expected structure.</summary>
        public static TransparencyException Malformed(string message)
        {
            return new TransparencyException(CryptoErrorCode.InvalidFormat, message);
        }

        /// <summary>The data has the expected structure, but proves something else than it should.</summary>
        public static TransparencyException Invalid(string message)
        {
            return new TransparencyException(CryptoErrorCode.AuthenticationFailed, message);
        }
    }
}
