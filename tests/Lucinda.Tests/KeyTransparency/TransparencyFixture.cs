// <copyright file="TransparencyFixture.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Tests.Messaging;
using System.Globalization;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>Opens the logs and clients in the files of the directory Formats.</summary>
    internal static class TransparencyFixture
    {
        /// <summary>The start of the file names. They follow version 06 of the draft.</summary>
        public const string FileName = "KeyTransparency-draft06-";

        /// <summary>The time of all answers except for the confirmation of the credential.</summary>
        public static readonly DateTimeOffset End = new(2027, 1, 3, 0, 0, 0, TimeSpan.Zero);

        public static readonly DateTimeOffset Confirmation = End.AddHours(30);

        public static FormatFile Load(TransparencyCipherSuite suite)
        {
            return FormatFile.Load(FileName + suite);
        }

        public static TransparencyConfiguration Configuration(FormatFile file, TransparencyDeploymentMode mode)
        {
            return Value(TransparencyConfiguration.Import(file[$"{mode}/configuration"]));
        }

        /// <summary>Opens a client as it was before it has received the answers.</summary>
        public static TransparencyClient Client(FormatFile file, TransparencyDeploymentMode mode, string name)
        {
            return Value(TransparencyClient.Import(Configuration(file, mode), file[$"{mode}/{name}"], () => name.StartsWith("confirmation", StringComparison.Ordinal) ? Confirmation : End));
        }

        public static TransparencyLog Log(FormatFile file, TransparencyDeploymentMode mode)
        {
            TransparencyLog log = Value(TransparencyLog.Import(
                file[$"{mode}/log-keys"],
                Enumerable.Range(0, 1000).Select(item => $"{mode}/log-entry-{item.ToString("000", CultureInfo.InvariantCulture)}").TakeWhile(file.Contains).Select(name => file[name]),
                () => End));
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                Value(log.SetAuditorTreeHead(file[$"{mode}/auditor-head"]));
            }

            return log;
        }

        public static TransparencyRequest Request(FormatFile file, TransparencyDeploymentMode mode, string name)
        {
            return Value(TransparencyRequest.Import(file[$"{mode}/{name}-request"]));
        }

        private static T Value<T>(CryptoResult<T> result)
        {
            return result.IsSuccess ? result.Value : throw new InvalidOperationException(result.Error);
        }
    }
}
