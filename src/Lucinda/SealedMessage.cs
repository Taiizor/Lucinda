// <copyright file="SealedMessage.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
namespace Lucinda
{
    /// <summary>
    /// A message whose sender only the recipient knows.
    /// </summary>
    /// <param name="PeerId">The name of the peer who sent the message.</param>
    /// <param name="Data">The data. It is empty when the message contained a sender key.</param>
    /// <param name="GroupId">The group whose sender key the message contained, or <c>null</c> for a normal message. The group session has it already.</param>
    public sealed record SealedMessage(string PeerId, byte[] Data, string? GroupId);

    /// <summary>
    /// What is known about the sender of a message.
    /// </summary>
    /// <param name="PeerId">The name under which the sender is known, or <c>null</c> when it is unknown.</param>
    /// <param name="CertifiedName">
    /// The name that a trusted server has certified in the message, or <c>null</c>. Messages of established sessions do not contain a certificate.
    /// </param>
    public sealed record SealedSender(string? PeerId, string? CertifiedName);
}
#endif
