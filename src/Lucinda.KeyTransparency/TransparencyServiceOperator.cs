// <copyright file="TransparencyServiceOperator.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency.Cryptography;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;

namespace Lucinda.KeyTransparency
{
    /// <summary>
    /// Authorizes new values of labels when a third party runs the log, see <see cref="TransparencyDeploymentMode.ThirdPartyManagement"/>. The third party cannot add any value without it.
    /// </summary>
    /// <remarks>
    /// The service operator receives all requests, decides who may send them, and passes them on: updates to <see cref="Authorize"/> and then to
    /// <see cref="TransparencyLog.AnswerAuthorized"/>, and all others unchanged. Users trust that it never authorizes two values for the same version. Therefore store <see cref="Export"/>
    /// before sending an authorization. All members are thread-safe.
    /// </remarks>
    public sealed class TransparencyServiceOperator
    {
        private const byte StateVersion = 1;

        private readonly object _lock = new();
        private readonly byte[] _privateKey;
        private readonly SortedDictionary<string, LabelCounter> _labels = new(StringComparer.Ordinal);

        /// <summary>Initializes a new instance of the <see cref="TransparencyServiceOperator"/> class that has not authorized any value.</summary>
        /// <param name="configuration">The configuration of the log, which contains the public key of the service operator.</param>
        /// <param name="privateKey">The private key from <see cref="GenerateKeyPair"/>.</param>
        public TransparencyServiceOperator(TransparencyConfiguration configuration, byte[] privateKey)
        {
            ArgumentNullException.ThrowIfNull(configuration);
            ArgumentNullException.ThrowIfNull(privateKey);
            Configuration = configuration;
            _privateKey = [.. privateKey];
        }

        /// <summary>Gets the configuration of the log.</summary>
        public TransparencyConfiguration Configuration { get; }

        /// <summary>Generates the keys of a service operator. The log needs the public key when it is created.</summary>
        /// <param name="suite">The algorithms of the log.</param>
        public static CryptoResult<AsymmetricKeyPair> GenerateKeyPair(TransparencyCipherSuite suite)
        {
            return Operation.Run(() => SuiteAlgorithms.GenerateSignatureKeyPair(suite));
        }

        /// <summary>Restores a service operator.</summary>
        /// <param name="configuration">The configuration of the log.</param>
        /// <param name="privateKey">The private key.</param>
        /// <param name="state">The data from <see cref="Export"/>.</param>
        public static CryptoResult<TransparencyServiceOperator> Import(TransparencyConfiguration configuration, byte[] privateKey, byte[] state)
        {
            return Operation.Run(() =>
            {
                TransparencyServiceOperator serviceOperator = new(Operation.Required(configuration), Operation.Required(privateKey));
                WireReader reader = new(Operation.Required(state));
                if (reader.Byte() != StateVersion || !reader.Raw(SuiteAlgorithms.HashSize).AsSpan().SequenceEqual(SuiteAlgorithms.Hash(configuration.Encoded)))
                {
                    throw TransparencyException.Malformed("The state belongs to another log, or to another version of this package.");
                }

                foreach ((string label, ulong next, uint? known) in reader.Vector(4, 10, item => (TransparencyRequest.ReadLabel(item), item.UInt64(), item.Optional(input => input.UInt32()))))
                {
                    serviceOperator._labels[label] = new LabelCounter(next, known);
                }

                reader.End();
                return serviceOperator;
            });
        }

        /// <summary>Returns what the service operator remembers, without the private key.</summary>
        public byte[] Export()
        {
            lock (_lock)
            {
                return new WireWriter()
                    .Byte(StateVersion)
                    .Raw(SuiteAlgorithms.Hash(Configuration.Encoded))
                    .Vector(_labels, 4, (item, label) => item
                        .Opaque(LabelValue.Encode(label.Key), 1)
                        .UInt64(label.Value.Next)
                        .Optional(label.Value.Known, (output, known) => output.UInt32(known)))
                    .ToArray();
            }
        }

        /// <summary>Signs the new values of a request.</summary>
        /// <param name="request">A request of the type <see cref="TransparencyRequestType.Update"/>. The application must be sure that its sender is the owner of the label.</param>
        /// <returns>The <c>ManagerUpdateRequest</c> structure of the draft, for <see cref="TransparencyLog.AnswerAuthorized"/>.</returns>
        public CryptoResult<byte[]> Authorize(TransparencyRequest request)
        {
            lock (_lock)
            {
                return Operation.Run(() =>
                {
                    if (Operation.Required(request).Type != TransparencyRequestType.Update)
                    {
                        throw new TransparencyException(CryptoErrorCode.InvalidArgument, "Only changes of a label need an authorization.");
                    }

                    LabelCounter counter = _labels.GetValueOrDefault(request.Label) ?? new LabelCounter(0, null);

                    // The log would ignore the values of somebody who does not know the newest version. Their versions would be lost, because nobody may get another value for them.
                    bool isOutdated = counter.Known != null && !(request.GreatestVersion >= counter.Known);
                    LabelValue[] values = [];
                    if (!isOutdated && request.Values.Length > 0)
                    {
                        if (counter.Next + (ulong)request.Values.Length - 1 > uint.MaxValue)
                        {
                            throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The label has too many versions.");
                        }

                        values = [.. request.Values.Select((value, index) => new LabelValue(value, Configuration.Algorithms.Signature.Sign(
                            _privateKey, LabelValue.GetSignedData(Configuration, request.Label, (uint)counter.Next + (uint)index, value))))];
                    }

                    _labels[request.Label] = new LabelCounter(counter.Next + (ulong)values.Length, isOutdated ? counter.Known : request.GreatestVersion);
                    ManagerUpdateRequest authorized = new(request.Last, request.Label, request.GreatestVersion, values, values.Length == 0 ? 0 : (uint)counter.Next);
                    return WireWriter.Write(writer => authorized.Write(writer, Configuration));
                });
            }
        }

        /// <param name="Next">The first version for which no value is authorized.</param>
        /// <param name="Known">The newest version that the owner has known.</param>
        private sealed record LabelCounter(ulong Next, uint? Known);
    }
}
