// <copyright file="WireReader.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using System.Buffers.Binary;

namespace Lucinda.KeyTransparency.Internal
{
    /// <summary>
    /// Reads what <see cref="WireWriter"/> has written. Every length is checked against the remaining input before memory is allocated.
    /// </summary>
    internal sealed class WireReader(byte[] data)
    {
        private readonly byte[] _data = data;
        private int _offset;

        public int Remaining => _data.Length - _offset;

        public int Position => _offset;

        public byte Byte()
        {
            return Take(1)[0];
        }

        public ushort UInt16()
        {
            return BinaryPrimitives.ReadUInt16BigEndian(Take(2));
        }

        public uint UInt32()
        {
            return BinaryPrimitives.ReadUInt32BigEndian(Take(4));
        }

        public ulong UInt64()
        {
            return BinaryPrimitives.ReadUInt64BigEndian(Take(8));
        }

        public byte[] Raw(int length)
        {
            return Take(length).ToArray();
        }

        public byte[] Opaque(int lengthSize)
        {
            return Raw(Length(lengthSize, 1));
        }

        /// <summary>Reads a vector of elements.</summary>
        /// <param name="lengthSize">The number of bytes of the length.</param>
        /// <param name="minimumSize">The size of the smallest element, which limits how many there can be.</param>
        /// <param name="read">Reads an element.</param>
        public T[] Vector<T>(int lengthSize, int minimumSize, Func<WireReader, T> read)
        {
            T[] values = new T[Length(lengthSize, minimumSize)];
            for (int i = 0; i < values.Length; i++)
            {
                values[i] = read(this);
            }

            return values;
        }

        public T? Optional<T>(Func<WireReader, T> read)
            where T : struct
        {
            return IsPresent() ? read(this) : null;
        }

        public byte[]? Optional(int size)
        {
            return IsPresent() ? Raw(size) : null;
        }

        public void End()
        {
            if (Remaining != 0)
            {
                throw TransparencyException.Malformed("There is unexpected data at the end.");
            }
        }

        private bool IsPresent()
        {
            return Byte() switch
            {
                0 => false,
                1 => true,
                _ => throw TransparencyException.Malformed("An optional value has an invalid marker."),
            };
        }

        private int Length(int lengthSize, int minimumSize)
        {
            uint length = lengthSize switch
            {
                1 => Byte(),
                2 => UInt16(),
                _ => UInt32(),
            };
            return length <= (uint)(Remaining / minimumSize) ? (int)length : throw TransparencyException.Malformed("A length exceeds the data.");
        }

        private ReadOnlySpan<byte> Take(int length)
        {
            if (length < 0 || length > Remaining)
            {
                throw TransparencyException.Malformed("The data is incomplete.");
            }

            ReadOnlySpan<byte> result = _data.AsSpan(_offset, length);
            _offset += length;
            return result;
        }
    }
}
