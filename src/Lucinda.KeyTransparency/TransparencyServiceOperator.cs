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
        /// <exception cref="ArgumentException">The log does not expect signatures of this key.</exception>
        public TransparencyServiceOperator(TransparencyConfiguration configuration, byte[] privateKey)
        {
            ArgumentNullException.ThrowIfNull(configuration);
            ArgumentNullException.ThrowIfNull(privateKey);
            CryptoResult<bool> isOperator = Operation.Run(() => configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement
                && configuration.Algorithms.Signature.GetPublicKey(privateKey).AsSpan().SequenceEqual(configuration.LeafPublicKey));
            if (isOperator.IsFailure || !isOperator.Value)
            {
                throw new ArgumentException("The log has another service operator, or none.", nameof(privateKey));
            }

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
                TransparencyServiceOperator serviceOperator;
                try
                {
                    serviceOperator = new TransparencyServiceOperator(Operation.Required(configuration), Operation.Required(privateKey));
                }
                catch (ArgumentException ex)
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, ex.Message);
                }

                WireReader reader = new(Operation.Required(state));
                if (reader.Byte() != StateVersion || !reader.Raw(SuiteAlgorithms.HashSize).AsSpan().SequenceEqual(SuiteAlgorithms.Hash(configuration.Encoded)))
                {
                    throw TransparencyException.Malformed("The state belongs to another log, or to another version of this package.");
                }

                foreach ((string label, LabelCounter counter) in reader.Vector(4, 11, item => (TransparencyRequest.ReadLabel(item), LabelCounter.Read(item, configuration))))
                {
                    serviceOperator._labels[label] = counter;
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
                    .Vector(_labels, 4, (item, label) => label.Value.Write(item.Opaque(LabelValue.Encode(label.Key), 1), Configuration))
                    .ToArray();
            }
        }

        /// <summary>
        /// Signs the new values of a request. When the same request comes again, for example because the log could not be reached, the result contains the same values for the same versions.
        /// </summary>
        /// <param name="request">A request of the type <see cref="TransparencyRequestType.Update"/>. The application must be sure that its sender is the owner of the label.</param>
        /// <returns>
        /// The <c>ManagerUpdateRequest</c> structure of the draft, for <see cref="TransparencyLog.AnswerAuthorized"/>. There is an error when the user wants to store something else, although the
        /// last authorized values have not arrived as far as the user knows. Use <see cref="AuthorizePending"/> then.
        /// </returns>
        public CryptoResult<byte[]> Authorize(TransparencyRequest request)
        {
            return AuthorizeCore(request, onlyPending: false);
        }

        /// <summary>
        /// Repeats the last authorization of a label. Nobody may get another value for the same version, so the values that were authorized first have to be stored first. Send the result to the
        /// log twice: the first time it stores the values if they have not arrived before, and the second time it answers what it has stored. Only this second answer is for the user, who can
        /// then try the new values again.
        /// </summary>
        /// <param name="request">The request for which <see cref="Authorize"/> has failed.</param>
        /// <returns>The <c>ManagerUpdateRequest</c> structure of the draft, or an error when nothing is pending.</returns>
        public CryptoResult<byte[]> AuthorizePending(TransparencyRequest request)
        {
            return AuthorizeCore(request, onlyPending: true);
        }

        private CryptoResult<byte[]> AuthorizeCore(TransparencyRequest request, bool onlyPending)
        {
            lock (_lock)
            {
                return Operation.Run(() =>
                {
                    if (Operation.Required(request).Type != TransparencyRequestType.Update)
                    {
                        throw new TransparencyException(CryptoErrorCode.InvalidArgument, "Only changes of a label need an authorization.");
                    }

                    // The log would refuse all of these, and their versions would be lost.
                    LabelCounter counter = _labels.GetValueOrDefault(request.Label) ?? new LabelCounter(0, null);
                    TransparencyLog.CheckValues(request.Values);
                    if (request.GreatestVersion >= counter.Next)
                    {
                        throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The user claims to know a version that was never authorized.");
                    }

                    // The values are stored, or were skipped, when the user knows a version that is not older.
                    AuthorizedValues? pending = request.GreatestVersion >= counter.Pending?.First ? null : counter.Pending;
                    AuthorizedValues? authorized = null;
                    if (onlyPending)
                    {
                        authorized = pending ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "No values of this label are pending.");
                    }
                    else if (request.Values.Length > 0)
                    {
                        authorized = pending ?? Sign(request, counter.Next);
                        if (!authorized.Values.Select(value => value.Value).SequenceEqual(request.Values, ByteArrayComparer.Instance))
                        {
                            throw new TransparencyException(CryptoErrorCode.General, "Other values of this label were authorized before, and the user does not know whether the log has stored them.");
                        }

                        counter = new LabelCounter(Math.Max(counter.Next, authorized.First + (ulong)authorized.Values.Length), authorized);
                        _labels[request.Label] = counter;
                    }

                    ManagerUpdateRequest result = new(request.Last, request.Label, request.GreatestVersion, authorized?.Values ?? [], authorized?.First ?? 0);
                    return WireWriter.Write(writer => result.Write(writer, Configuration));
                });
            }
        }

        private AuthorizedValues Sign(TransparencyRequest request, ulong first)
        {
            return first + (ulong)request.Values.Length - 1 <= uint.MaxValue
                ? new AuthorizedValues((uint)first, [.. request.Values.Select((value, index) => new LabelValue(value, Configuration.Algorithms.Signature.Sign(
                    _privateKey, LabelValue.GetSignedData(Configuration, request.Label, (uint)first + (uint)index, value))))])
                : throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The label has too many versions.");
        }

        /// <param name="First">The version of the first value.</param>
        /// <param name="Values">The signed values.</param>
        private sealed record AuthorizedValues(uint First, LabelValue[] Values);

        /// <param name="Next">The first version for which no value is authorized.</param>
        /// <param name="Pending">The last authorized values. Nobody knows whether the log has stored them until the owner knows a version that is not older.</param>
        private sealed record LabelCounter(ulong Next, AuthorizedValues? Pending)
        {
            public static LabelCounter Read(WireReader reader, TransparencyConfiguration configuration)
            {
                ulong next = reader.UInt64();
                uint first = reader.UInt32();
                LabelValue[] values = reader.Vector(1, 4, item => LabelValue.Read(item, configuration));
                return next <= uint.MaxValue + 1UL && first + (ulong)values.Length <= next
                    ? new LabelCounter(next, values.Length == 0 ? null : new AuthorizedValues(first, values))
                    : throw TransparencyException.Malformed("The state of the service operator is invalid.");
            }

            public void Write(WireWriter writer, TransparencyConfiguration configuration)
            {
                writer.UInt64(Next).UInt32(Pending?.First ?? 0).Vector(Pending?.Values ?? [], 1, (item, value) => value.Write(item, configuration));
            }
        }
    }
}
