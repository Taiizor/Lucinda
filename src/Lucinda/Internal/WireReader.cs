// <copyright file="WireReader.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System;
using System.Text;

namespace Lucinda.Internal
{
    /// <summary>
    /// Bounds-checked counterpart of <see cref="WireWriter"/>. Every length is compared with the
    /// remaining input before memory is allocated, so hostile input cannot cause large allocations.
    /// </summary>
    internal sealed class WireReader(byte[] data)
    {
        private readonly byte[] _data = data;
        private int _offset;

        public int Remaining => _data.Length - _offset;

        /// <summary>Gets the number of bytes that were read so far.</summary>
        public int Position => _offset;

        public byte Byte()
        {
            Require(1);
            return _data[_offset++];
        }

        public bool Bool()
        {
            return Byte() switch
            {
                0 => false,
                1 => true,
                _ => throw Malformed("invalid flag"),
            };
        }

        public ushort UInt16()
        {
            int high = Byte();
            return (ushort)((high << 8) | Byte());
        }

        public uint UInt32()
        {
            uint high = UInt16();
            return (high << 16) | UInt16();
        }

        public long Int64()
        {
            ulong high = UInt32();
            return (long)((high << 32) | UInt32());
        }

        public byte[] Raw(int length)
        {
            Require(length);
            byte[] result = new byte[length];
            Buffer.BlockCopy(_data, _offset, result, 0, length);
            _offset += length;
            return result;
        }

        public byte[] Vector(int maxLength = int.MaxValue)
        {
            uint length = UInt32();
            if (length > (uint)maxLength || length > (uint)Remaining)
            {
                throw Malformed("invalid length");
            }

            return Raw((int)length);
        }

        public byte[]? Optional(int maxLength = int.MaxValue)
        {
            return Bool() ? Vector(maxLength) : null;
        }

        public string Text(int maxLength = 4096)
        {
            byte[] bytes = Vector(maxLength);
            try
            {
                return new UTF8Encoding(false, true).GetString(bytes);
            }
            catch (ArgumentException)
            {
                throw Malformed("invalid text");
            }
        }

        /// <summary>Reads a count of items that each take at least <paramref name="minItemSize"/> bytes.</summary>
        public int Count(int minItemSize)
        {
            uint count = UInt32();
            if (count > (uint)(Remaining / minItemSize))
            {
                throw Malformed("invalid count");
            }

            return (int)count;
        }

        /// <summary>Returns everything that is left.</summary>
        public byte[] Rest()
        {
            return Raw(Remaining);
        }

        public void End()
        {
            if (Remaining != 0)
            {
                throw Malformed("unexpected trailing data");
            }
        }

        private void Require(int count)
        {
            if (count < 0 || count > Remaining)
            {
                throw Malformed("data is truncated");
            }
        }

        private static ProtocolException Malformed(string reason)
        {
            return new ProtocolException(CryptoErrorCode.InvalidFormat, $"Malformed data: {reason}.");
        }
    }
}
