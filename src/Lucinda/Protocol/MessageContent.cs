// <copyright file="MessageContent.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#if NET6_0_OR_GREATER
using Lucinda.Abstractions;
using Lucinda.Internal;

namespace Lucinda.Protocol
{
    /// <summary>What a decrypted message contains.</summary>
    internal enum ContentKind : byte
    {
        /// <summary>Data of the application.</summary>
        Application = 1,

        /// <summary>A sender key for a group.</summary>
        GroupKey = 2,

        /// <summary>A message between devices of accounts, see <see cref="Accounts.AccountContent"/>.</summary>
        Account = 3,
    }

    /// <summary>
    /// The plaintext format of messages: the kind, the time, the length and the data, padded with zeros so that the size of a
    /// message reveals its length only in steps of <see cref="PaddingSize"/> bytes.
    /// </summary>
    /// <param name="Kind">What the data is.</param>
    /// <param name="Data">The data.</param>
    /// <param name="SentAt">The time in milliseconds, according to the clock of the sender.</param>
    internal readonly record struct MessageContent(ContentKind Kind, byte[] Data, long SentAt)
    {
        public const int PaddingSize = 160;

        public static byte[] Encode(ContentKind kind, long sentAt, byte[] data)
        {
            int length = checked(13 + data.Length);
            int padded = checked((length + PaddingSize - 1) / PaddingSize * PaddingSize);
            using WireWriter writer = new();
            return writer.Byte((byte)kind).Int64(sentAt).Vector(data).Raw(new byte[padded - length]).ToArray();
        }

        public static MessageContent Decode(byte[] content)
        {
            WireReader reader = new(content);
            ContentKind kind = (ContentKind)reader.Byte();
            long sentAt = reader.Int64();
            return new MessageContent(kind, reader.Vector(), sentAt);
        }

        /// <summary>Refuses content of another kind. The message can then be received again with the right method.</summary>
        public MessageContent Require(ContentKind expected)
        {
            return Kind == expected
                ? this
                : throw new ProtocolException(CryptoErrorCode.UnexpectedContent, $"The message contains {Kind} instead of {expected}.");
        }
    }
}
#endif
