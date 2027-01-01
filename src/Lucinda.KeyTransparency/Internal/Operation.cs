// <copyright file="Operation.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Security.Cryptography;

namespace Lucinda.KeyTransparency.Internal
{
    /// <summary>Turns the exceptions of internal code into results.</summary>
    internal static class Operation
    {
        public static CryptoResult<T> Run<T>(Func<T> action)
        {
            try
            {
                return CryptoResult<T>.Success(action());
            }
            catch (TransparencyException ex)
            {
                return CryptoResult<T>.Failure(ex.Message, ex.Code);
            }
            catch (CryptographicException ex)
            {
                return CryptoResult<T>.Failure(ex.Message, CryptoErrorCode.General);
            }
        }

        public static T Required<T>(T? value)
            where T : class
        {
            return value ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "A required value is missing.");
        }
    }
}
