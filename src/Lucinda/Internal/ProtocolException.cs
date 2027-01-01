// <copyright file="ProtocolException.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System;
using System.Text;
using System.Threading;
#if NET6_0_OR_GREATER
using System.Threading.Tasks;
#endif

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
            catch (Exception ex) when (ex is not ObjectDisposedException)
            {
                return Describe<T>(operation, ex);
            }
        }

#if NET6_0_OR_GREATER
        /// <summary>Runs an operation. When the caller has cancelled it, the exception for that is passed on.</summary>
        public static async ValueTask<CryptoResult<T>> RunAsync<T>(string operation, Func<ValueTask<T>> action, CancellationToken cancellationToken = default)
        {
            try
            {
                return CryptoResult<T>.Success(await action().ConfigureAwait(false));
            }
            catch (Exception ex) when (ex is not ObjectDisposedException && !(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                return Describe<T>(operation, ex);
            }
        }
#endif

        private static CryptoResult<T> Describe<T>(string operation, Exception exception)
        {
            return CryptoResult<T>.Failure($"{operation} failed: {exception.Message}", exception switch
            {
                ProtocolException protocol => protocol.Code,
                PlatformNotSupportedException => CryptoErrorCode.AlgorithmUnavailable,
                _ => CryptoErrorCode.General,
            });
        }
    }
}
