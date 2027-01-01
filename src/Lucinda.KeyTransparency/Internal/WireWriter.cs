// <copyright file="WireWriter.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Buffers.Binary;

namespace Lucinda.KeyTransparency.Internal
{
    /// <summary>
    /// Writes the presentation language of section 2.1. It differs from TLS in one point: the length of a vector is the number of its elements, and not of its bytes.
    /// </summary>
    internal sealed class WireWriter
    {
        private readonly MemoryStream _buffer = new();

        /// <summary>Returns what an action has written.</summary>
        public static byte[] Write(Action<WireWriter> write)
        {
            WireWriter writer = new();
            write(writer);
            return writer.ToArray();
        }

        public WireWriter Byte(byte value)
        {
            _buffer.WriteByte(value);
            return this;
        }

        public WireWriter UInt16(ushort value)
        {
            byte[] bytes = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(bytes, value);
            return Raw(bytes);
        }

        public WireWriter UInt32(uint value)
        {
            byte[] bytes = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
            return Raw(bytes);
        }

        public WireWriter UInt64(ulong value)
        {
            byte[] bytes = new byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
            return Raw(bytes);
        }

        /// <summary>Writes bytes whose number the reader knows.</summary>
        public WireWriter Raw(byte[] value)
        {
            _buffer.Write(value, 0, value.Length);
            return this;
        }

        /// <summary>Writes an opaque vector.</summary>
        /// <param name="value">The bytes.</param>
        /// <param name="lengthSize">The number of bytes of the length: 1, 2 or 4.</param>
        public WireWriter Opaque(byte[] value, int lengthSize)
        {
            return Length(value.Length, lengthSize).Raw(value);
        }

        /// <summary>Writes a vector of elements.</summary>
        public WireWriter Vector<T>(IReadOnlyCollection<T> values, int lengthSize, Action<WireWriter, T> write)
        {
            Length(values.Count, lengthSize);
            foreach (T value in values)
            {
                write(this, value);
            }

            return this;
        }

        public WireWriter Optional<T>(T? value, Action<WireWriter, T> write)
            where T : struct
        {
            Byte(value.HasValue ? (byte)1 : (byte)0);
            if (value.HasValue)
            {
                write(this, value.Value);
            }

            return this;
        }

        public WireWriter Optional(byte[]? value)
        {
            Byte(value != null ? (byte)1 : (byte)0);
            return value != null ? Raw(value) : this;
        }

        public byte[] ToArray()
        {
            return _buffer.ToArray();
        }

        private WireWriter Length(int length, int lengthSize)
        {
            return lengthSize switch
            {
                1 when length <= byte.MaxValue => Byte((byte)length),
                2 when length <= ushort.MaxValue => UInt16((ushort)length),
                4 => UInt32((uint)length),
                _ => throw TransparencyException.Malformed("A value is too long for its field."),
            };
        }
    }
}
