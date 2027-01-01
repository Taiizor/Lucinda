// <copyright file="TransparencyRequest.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Internal;
using System.Text;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// A request of a <see cref="TransparencyClient"/>. The application sends what <see cref="Export"/> returns to the log, and passes the answer to the client together with this object.
    /// </summary>
    public sealed class TransparencyRequest
    {
        /// <summary>The maximum size of a label in UTF-8.</summary>
        internal const int MaximumLabelSize = byte.MaxValue;

        private static readonly UTF8Encoding StrictEncoding = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

        internal TransparencyRequest(TransparencyRequestType type, ulong? last, string label = "")
        {
            Type = type;
            Last = last;
            Label = label;
        }

        /// <summary>Gets the operation.</summary>
        public TransparencyRequestType Type { get; }

        /// <summary>Gets the label, or an empty string for <see cref="TransparencyRequestType.Distinguished"/>. A server decides with it who may send the request.</summary>
        public string Label { get; }

        /// <summary>Gets a value indicating whether only the owner of the label may send this request. The answer could otherwise reveal values, or a stranger could change them.</summary>
        public bool RequiresOwner => Type is TransparencyRequestType.OwnerInit or TransparencyRequestType.OwnerMonitor or TransparencyRequestType.Update;

        /// <summary>Gets the number of entries of the log that the user has seen.</summary>
        internal ulong? Last { get; }

        /// <summary>Gets the version to search for, or <c>null</c> for the newest one.</summary>
        internal uint? Version { get; init; }

        /// <summary>Gets the monitoring map: a position, and a version that exists there.</summary>
        internal (ulong Position, uint Version)[] Entries { get; init; } = [];

        /// <summary>Gets the distinguished entry up to which the owner knows the log, or up to which the user knows the distinguished entries.</summary>
        internal ulong? Start { get; init; }

        /// <summary>Gets the newest version that the owner knows.</summary>
        internal uint? GreatestVersion { get; init; }

        /// <summary>Gets the new values.</summary>
        internal byte[][] Values { get; init; } = [];

        /// <summary>Reads a request on the server.</summary>
        /// <param name="data">The data from <see cref="Export"/>.</param>
        public static CryptoResult<TransparencyRequest> Import(byte[] data)
        {
            return Operation.Run(() =>
            {
                WireReader reader = new(Operation.Required(data));
                TransparencyRequest request = Read(reader);
                reader.End();
                return request;
            });
        }

        /// <summary>Returns the request for the log: a byte with the <see cref="Type"/>, and the structure of the draft.</summary>
        public byte[] Export()
        {
            WireWriter writer = new WireWriter().Byte((byte)Type).Optional(Last, WriteUInt64);
            if (Type != TransparencyRequestType.Distinguished)
            {
                writer.Opaque(Encoding.UTF8.GetBytes(Label), 1);
            }

            switch (Type)
            {
                case TransparencyRequestType.Search:
                    writer.Optional(Version, WriteUInt32);
                    break;
                case TransparencyRequestType.Monitor:
                    writer.Vector(Entries, 1, WriteEntry);
                    break;
                case TransparencyRequestType.OwnerInit:
                case TransparencyRequestType.Distinguished:
                    writer.Optional(Start, WriteUInt64);
                    break;
                case TransparencyRequestType.OwnerMonitor:
                    writer.Vector(Entries, 1, WriteEntry).Optional(Start, WriteUInt64).Optional(GreatestVersion, WriteUInt32);
                    break;
                default:
                    writer.Optional(GreatestVersion, WriteUInt32).Vector(Values, 1, (item, value) => item.Opaque(value, 4));
                    break;
            }

            return writer.ToArray();

            static void WriteUInt64(WireWriter item, ulong value)
            {
                item.UInt64(value);
            }

            static void WriteUInt32(WireWriter item, uint value)
            {
                item.UInt32(value);
            }

            static void WriteEntry(WireWriter item, (ulong Position, uint Version) entry)
            {
                item.UInt64(entry.Position).UInt32(entry.Version);
            }
        }

        /// <summary>Checks a label of the application.</summary>
        internal static string CheckLabel(string label)
        {
            try
            {
                return StrictEncoding.GetByteCount(Operation.Required(label)) is > 0 and <= MaximumLabelSize
                    ? label
                    : throw new TransparencyException(CryptoErrorCode.InvalidArgument, "A label must have between 1 and 255 bytes in UTF-8.");
            }
            catch (EncoderFallbackException)
            {
                throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The label is not valid Unicode.");
            }
        }

        internal static string ReadLabel(WireReader reader)
        {
            try
            {
                string label = StrictEncoding.GetString(reader.Opaque(1));
                return label.Length > 0 ? label : throw TransparencyException.Malformed("The label is empty.");
            }
            catch (DecoderFallbackException)
            {
                throw TransparencyException.Malformed("The label is not valid UTF-8.");
            }
        }

        private static TransparencyRequest Read(WireReader reader)
        {
            TransparencyRequestType type = (TransparencyRequestType)reader.Byte();
            if (type is < TransparencyRequestType.Search or > TransparencyRequestType.Distinguished)
            {
                throw TransparencyException.Malformed("The type of a request is unknown.");
            }

            ulong? last = reader.Optional(ReadUInt64);
            string label = type == TransparencyRequestType.Distinguished ? string.Empty : ReadLabel(reader);
            return type switch
            {
                TransparencyRequestType.Search => new TransparencyRequest(type, last, label) { Version = reader.Optional(ReadUInt32) },
                TransparencyRequestType.Monitor => new TransparencyRequest(type, last, label) { Entries = ReadEntries(reader) },
                TransparencyRequestType.OwnerInit or TransparencyRequestType.Distinguished => new TransparencyRequest(type, last, label) { Start = reader.Optional(ReadUInt64) },
                TransparencyRequestType.OwnerMonitor => new TransparencyRequest(type, last, label)
                {
                    Entries = ReadEntries(reader),
                    Start = reader.Optional(ReadUInt64),
                    GreatestVersion = reader.Optional(ReadUInt32),
                },
                _ => new TransparencyRequest(type, last, label)
                {
                    GreatestVersion = reader.Optional(ReadUInt32),
                    Values = reader.Vector(1, sizeof(uint), item => item.Opaque(4)),
                },
            };

            static ulong ReadUInt64(WireReader item)
            {
                return item.UInt64();
            }

            static uint ReadUInt32(WireReader item)
            {
                return item.UInt32();
            }

            static (ulong Position, uint Version)[] ReadEntries(WireReader item)
            {
                return item.Vector(1, sizeof(ulong) + sizeof(uint), entry => (entry.UInt64(), entry.UInt32()));
            }
        }
    }
}
