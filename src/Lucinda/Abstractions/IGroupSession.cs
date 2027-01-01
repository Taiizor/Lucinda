// <copyright file="IGroupSession.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System;
using System.Collections.Generic;

namespace Lucinda.Abstractions
{
    /// <summary>
    /// A group conversation in which every member encrypts a message once for all members, with its own sender key.
    /// </summary>
    public interface IGroupSession : IDisposable
    {
        /// <summary>
        /// Gets the identifier of the group. Messages of other groups are rejected.
        /// </summary>
        string GroupId { get; }

        /// <summary>
        /// Gets the participant ID of the local user.
        /// </summary>
        string LocalParticipantId { get; }

        /// <summary>
        /// Gets a value indicating whether the local user has a sender key.
        /// </summary>
        bool IsInitialized { get; }

        /// <summary>
        /// Gets a value indicating whether <see cref="ReKey"/> has to be called before the next message.
        /// </summary>
        bool IsRekeyRequired { get; }

        /// <summary>
        /// Creates the first sender key of the local user.
        /// </summary>
        /// <returns><c>true</c>, or a failure when there is a sender key already.</returns>
        CryptoResult<bool> Initialize();

        /// <summary>
        /// Adds a member. Only members can add sender keys, and only they should get the sender key of the local user. The application
        /// decides who belongs to the group.
        /// </summary>
        /// <param name="participantId">The member.</param>
        /// <returns><c>true</c> when the member is new, <c>false</c> when it was a member already, or a failure.</returns>
        CryptoResult<bool> AddParticipant(string participantId);

        /// <summary>
        /// Serializes the sender key of the local user for the other members. The result contains a secret: send it only to members, and
        /// only through an encrypted and authenticated channel.
        /// </summary>
        /// <returns>The serialized sender key.</returns>
        CryptoResult<byte[]> CreateDistributionMessage();

        /// <summary>
        /// Adds a sender key of a member. The keys may arrive in any order.
        /// </summary>
        /// <param name="participantId">The member from whom the key was received, as the channel authenticated it.</param>
        /// <param name="distributionData">The serialized sender key.</param>
        /// <returns>
        /// <c>true</c>, or a failure. <see cref="CryptoErrorCode.NotAMember"/> means that the participant was not added or has been removed.
        /// <see cref="CryptoErrorCode.OutdatedKey"/> means that a later key is known. This can also happen when the clock of the member was
        /// wrong before; remove the member and add it again in this case.
        /// </returns>
        CryptoResult<bool> ProcessDistributionMessage(string participantId, byte[] distributionData);

        /// <summary>
        /// Encrypts and signs a message for the group.
        /// </summary>
        /// <param name="plaintext">The data.</param>
        /// <returns>The message to transport.</returns>
        CryptoResult<byte[]> Encrypt(byte[] plaintext);

        /// <summary>
        /// Checks whether a message belongs to this group. Messages show neither their group nor their sender, so an application that is in several
        /// groups can find the right one this way.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <returns><c>true</c> when the sender key of the message is known.</returns>
        bool Recognizes(byte[] message);

        /// <summary>
        /// Verifies and decrypts a message of another member. Every message can be decrypted once.
        /// </summary>
        /// <param name="message">The received message.</param>
        /// <returns>The data and its sender.</returns>
        CryptoResult<ReceivedGroupMessage> Decrypt(byte[] message);

        /// <summary>
        /// Replaces the sender key of the local user. Afterwards the new key has to be sent to all remaining members.
        /// </summary>
        /// <returns><c>true</c>, or a failure.</returns>
        CryptoResult<bool> ReKey();

        /// <summary>
        /// Removes a member and its sender keys. The member may know the current sender key of the local user, so
        /// <see cref="Encrypt"/> fails until <see cref="ReKey"/> was called.
        /// </summary>
        /// <param name="participantId">The member.</param>
        /// <returns><c>true</c> when the participant was a member.</returns>
        bool RemoveParticipant(string participantId);

        /// <summary>
        /// Gets the other members.
        /// </summary>
        /// <returns>The participant IDs.</returns>
        IReadOnlyList<string> GetParticipants();

        /// <summary>
        /// Checks whether a participant is a member.
        /// </summary>
        /// <param name="participantId">The participant.</param>
        /// <returns><c>true</c> when the participant was added and not removed.</returns>
        bool HasParticipant(string participantId);

        /// <summary>
        /// Checks whether a sender key of a member is known.
        /// </summary>
        /// <param name="participantId">The member.</param>
        /// <returns><c>true</c> when messages of the member can be decrypted.</returns>
        bool HasSenderKey(string participantId);
    }

    /// <summary>
    /// A decrypted group message.
    /// </summary>
    /// <param name="senderId">The participant ID of the sender.</param>
    /// <param name="data">The data.</param>
    public sealed class ReceivedGroupMessage(string senderId, byte[] data)
    {
        /// <summary>
        /// Gets the participant ID of the sender. The signature of the message proves it.
        /// </summary>
        public string SenderId { get; } = senderId;

        /// <summary>
        /// Gets the data.
        /// </summary>
        public byte[] Data { get; } = data;
    }
}
