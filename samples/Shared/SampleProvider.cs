// <copyright file="SampleProvider.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.BouncyCastle;
using Lucinda.Providers;

namespace Lucinda.Samples
{
    /// <summary>
    /// What all samples share.
    /// </summary>
    internal static class SampleProvider
    {
        /// <summary>
        /// Gets the provider that makes the samples run everywhere. An application that only targets platforms with ML-KEM does not
        /// need the Lucinda.BouncyCastle package, and can leave out this setting.
        /// </summary>
        public static ICryptoProvider? Current =>
            DotNetCryptoProvider.IsPostQuantumSupported ? null : BouncyCastleCryptoProvider.Instance;

        /// <summary>Returns the value, or ends the sample with the error.</summary>
        public static T OrThrow<T>(this CryptoResult<T> result)
        {
            return result.IsSuccess ? result.Value : throw new InvalidOperationException($"{result.ErrorCode}: {result.Error}");
        }

        public static void Title(string text)
        {
            Console.WriteLine();
            Console.WriteLine($"=== {text} ===");
        }
    }
}
