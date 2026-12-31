// <copyright file="ProtocolException.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System;
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Internal
{
    /// <summary>
    /// Carries a <see cref="CryptoErrorCode"/> through internal code. It never leaves the public API:
    /// every public entry point converts it with <see cref="Guarded.Run{T}(string, Func{T})"/>.
    /// </summary>
    internal sealed class ProtocolException(CryptoErrorCode code, string message) : Exception(message)
    {
        public CryptoErrorCode Code { get; } = code;
    }

    /// <summary>
    /// Converts exceptions of internal code to <see cref="CryptoResult{T}"/>.
    /// </summary>
    internal static class Guarded
    {
        /// <summary>
        /// Rejects text that has no exact UTF-8 encoding. Two such names would become the same one when they are stored.
        /// </summary>
        public static string RequireName(string? value, string name)
        {
            if (string.IsNullOrEmpty(value))
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is required.");
            }

            try
            {
                new UTF8Encoding(false, true).GetByteCount(value);
                return value!;
            }
            catch (EncoderFallbackException)
            {
                throw new ProtocolException(CryptoErrorCode.InvalidArgument, $"The argument '{name}' is not valid Unicode text.");
            }
        }

        public static CryptoResult<T> Run<T>(string operation, Func<T> action)
        {
            try
            {
                return CryptoResult<T>.Success(action());
            }
            catch (ProtocolException ex)
            {
                return CryptoResult<T>.Failure($"{operation} failed: {ex.Message}", ex.Code);
            }
            catch (PlatformNotSupportedException ex)
            {
                return CryptoResult<T>.Failure($"{operation} failed: {ex.Message}", CryptoErrorCode.AlgorithmUnavailable);
            }
            catch (CryptographicException ex)
            {
                return CryptoResult<T>.Failure($"{operation} failed: {ex.Message}", CryptoErrorCode.General);
            }
            catch (ObjectDisposedException)
            {
                throw;
            }
            catch (Exception ex)
            {
                return CryptoResult<T>.Failure($"{operation} failed: {ex.Message}", CryptoErrorCode.General);
            }
        }
    }
}
