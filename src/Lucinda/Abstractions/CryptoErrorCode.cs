// <copyright file="CryptoErrorCode.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

namespace Lucinda.Abstractions
{
    /// <summary>
    /// Machine-readable reason for a failed <see cref="CryptoResult{T}"/>.
    /// </summary>
    public enum CryptoErrorCode
    {
        /// <summary>The operation succeeded.</summary>
        None = 0,

        /// <summary>The operation failed for a reason that has no dedicated code.</summary>
        General = 1,

        /// <summary>An argument was missing, empty or out of range.</summary>
        InvalidArgument = 2,

        /// <summary>The input is not a well-formed Lucinda message, bundle or key.</summary>
        InvalidFormat = 3,

        /// <summary>Authentication failed: the data was tampered with, forged, or protected with another key.</summary>
        AuthenticationFailed = 4,

        /// <summary>The requested algorithm is not available on this platform with the configured provider.</summary>
        AlgorithmUnavailable = 5,

        /// <summary>The message was already processed, or its key has been deleted.</summary>
        DuplicateMessage = 6,

        /// <summary>There is no session or sender key for the given peer.</summary>
        NoSession = 7,

        /// <summary>The peer presented an identity that differs from the one that is on record.</summary>
        IdentityChanged = 8,

        /// <summary>The message refers to a pre-key that is unknown, already used, or expired.</summary>
        PreKeyUnavailable = 9,

        /// <summary>Too many messages were skipped; the message is outside the accepted window.</summary>
        TooManySkippedMessages = 10,

        /// <summary>The sender key must be replaced before more group messages can be sent.</summary>
        RekeyRequired = 11,

        /// <summary>The decrypted content is of another kind than the called method handles.</summary>
        UnexpectedContent = 12,

        /// <summary>Reading from or writing to the configured storage failed.</summary>
        StorageFailed = 13,

        /// <summary>The local identity has not been created yet.</summary>
        NoIdentity = 14,

        /// <summary>The participant is not a member of the group.</summary>
        NotAMember = 15,

        /// <summary>The sender key is older than the known ones, or claims to be from the future.</summary>
        OutdatedKey = 16,

        /// <summary>The sender of the message is unknown, and nobody has certified a name, or the certified account has a newer device list.</summary>
        UnknownSender = 17,

        /// <summary>
        /// The device does not belong to the account, or not any more. It can also be a new one whose device list is still on the way: get the list from the server before you throw a message away.
        /// </summary>
        UnknownDevice = 18,
    }
}
