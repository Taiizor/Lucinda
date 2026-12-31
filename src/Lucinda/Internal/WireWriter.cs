// <copyright file="WireWriter.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Utilities;
using System;
using System.Text;

namespace Lucinda.Internal
{
    /// <summary>
    /// Writes the big-endian, length-prefixed encoding that all Lucinda 2.0 structures use.
    /// The buffer is wiped when the writer grows and when it is disposed, because it may hold secrets.
    /// </summary>
    internal sealed class WireWriter : IDisposable
    {
        private byte[] _buffer = new byte[256];
        private int _length;

        public WireWriter Byte(byte value)
        {
            Reserve(1);
            _buffer[_length++] = value;
            return this;
        }

        public WireWriter Bool(bool value)
        {
            return Byte(value ? (byte)1 : (byte)0);
        }

        public WireWriter UInt16(ushort value)
        {
            return Byte((byte)(value >> 8)).Byte((byte)value);
        }

        public WireWriter UInt32(uint value)
        {
            return UInt16((ushort)(value >> 16)).UInt16((ushort)value);
        }

        public WireWriter Int64(long value)
        {
            return UInt32((uint)(value >> 32)).UInt32((uint)value);
        }

        /// <summary>Writes bytes without a length. The reader has to know the length.</summary>
        public WireWriter Raw(byte[] value)
        {
            Reserve(value.Length);
            Buffer.BlockCopy(value, 0, _buffer, _length, value.Length);
            _length += value.Length;
            return this;
        }

        /// <summary>Writes a 32-bit length followed by the bytes.</summary>
        public WireWriter Vector(byte[] value)
        {
            return UInt32((uint)value.Length).Raw(value);
        }

        /// <summary>Writes a presence flag, and the vector when it is present.</summary>
        public WireWriter Optional(byte[]? value)
        {
            Bool(value != null);
            return value == null ? this : Vector(value);
        }

        public WireWriter Text(string value)
        {
            return Vector(Encoding.UTF8.GetBytes(value));
        }

        public byte[] ToArray()
        {
            byte[] result = new byte[_length];
            Buffer.BlockCopy(_buffer, 0, result, 0, _length);
            return result;
        }

        public void Dispose()
        {
            CryptoHelpers.SecureClear(_buffer);
            _buffer = [];
            _length = 0;
        }

        private void Reserve(int count)
        {
            int required = checked(_length + count);
            if (required <= _buffer.Length)
            {
                return;
            }

            byte[] larger = new byte[Math.Max(required, _buffer.Length * 2)];
            Buffer.BlockCopy(_buffer, 0, larger, 0, _length);
            CryptoHelpers.SecureClear(_buffer);
            _buffer = larger;
        }
    }
}
