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
    /// The service operator receives all requests, decides who may send them, and passes them on: updates to <see cref="Authorize"/>, then to <see cref="TransparencyLog.AnswerAuthorized"/>, and
    /// then to <see cref="Confirm"/>, and all others unchanged. Users trust that it never authorizes two values for the same version. So it needs a storage that does not forget. The connection with the
    /// log has to be authenticated, for example with TLS on both sides. All members are thread-safe, but only one instance may use the key.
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
        /// <param name="store">
        /// Stores the new state, which is the same as the result of <see cref="Export"/>. It runs before anything is authorized, and no other operation runs at the same time. It must not return before the
        /// state is stored. When it throws, nothing is authorized, and the state must not be stored later either, after a newer one.
        /// </param>
        /// <param name="skipLostVersions">
        /// Use <c>true</c> only when the log has refused the authorization of the same request although it has values: the log then lacks versions that were confirmed. The new values get the next
        /// number, and the log skips the lost ones.
        /// </param>
        /// <returns>
        /// The <c>ManagerUpdateRequest</c> structure of the draft, for <see cref="TransparencyLog.AnswerAuthorized"/>. When the user does not know the newest version, it contains no values, and the
        /// answer only tells what is new. An error with <see cref="CryptoErrorCode.General"/> means that nobody knows yet whether the log has stored the last authorized values. Then pass the
        /// result of <see cref="AuthorizePending"/> to the log and to <see cref="Confirm"/>, and try it again.
        /// </returns>
        public CryptoResult<byte[]> Authorize(TransparencyRequest request, Action<byte[]> store, bool skipLostVersions = false)
        {
            return Run(() =>
            {
                if (Operation.Required(request).Type != TransparencyRequestType.Update)
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, "Only changes of a label need an authorization.");
                }

                // The log would refuse all of these.
                LabelCounter counter = _labels.GetValueOrDefault(request.Label) ?? new LabelCounter(0, null);
                TransparencyLog.CheckValues(request.Values);
                ulong known = request.GreatestVersion + 1UL ?? 0;
                if (known > counter.Next)
                {
                    throw new TransparencyException(CryptoErrorCode.InvalidArgument, "The user claims to know a version that was never authorized.");
                }

                AuthorizedValues? authorized = null;
                if (request.Values.Length > 0 && counter.Pending != null)
                {
                    // What the user claims to know is no reason to forget them: a thief could claim everything, and every authorization that the log does not get costs a version.
                    authorized = known == counter.Pending.First && counter.Pending.Values.Select(value => value.Value).SequenceEqual(request.Values, ByteArrayComparer.Instance)
                        ? counter.Pending
                        : throw new TransparencyException(CryptoErrorCode.General, "Nobody knows yet whether the log has stored the values of this label that were authorized before.");
                }
                else if (request.Values.Length > 0 && (known == counter.Next || skipLostVersions))
                {
                    authorized = Sign(request, counter.Next);
                    Change(request.Label, new LabelCounter(counter.Next + (ulong)authorized.Values.Length, authorized), store);
                }

                return Write(new ManagerUpdateRequest(request.Last, request.Label, request.GreatestVersion, authorized?.Values ?? [], authorized?.First ?? 0));
            });
        }

        /// <summary>
        /// Repeats the last authorization of a label when the answer of the log got lost. Nobody may get another value for the same version, so these values have to be stored first. The answer of the
        /// log is not for a user: <see cref="Confirm"/> the authorization, and then <see cref="Authorize"/> the request of the user again.
        /// </summary>
        /// <param name="label">The label of the request for which <see cref="Authorize"/> has failed.</param>
        /// <returns>The <c>ManagerUpdateRequest</c> structure of the draft, or an error when nothing is pending.</returns>
        public CryptoResult<byte[]> AuthorizePending(string label)
        {
            return Run(() =>
            {
                AuthorizedValues pending = _labels.GetValueOrDefault(Operation.Required(label))?.Pending
                    ?? throw new TransparencyException(CryptoErrorCode.InvalidArgument, "No values of this label are pending.");
                return Write(new ManagerUpdateRequest(null, label, pending.First == 0 ? null : pending.First - 1, pending.Values, pending.First));
            });
        }

        /// <summary>
        /// Notes that the log has stored the values of an authorization. Call this for every answer of <see cref="TransparencyLog.AnswerAuthorized"/>.
        /// </summary>
        /// <param name="authorization">The result of <see cref="Authorize"/> or <see cref="AuthorizePending"/>.</param>
        /// <param name="answer">The answer of the log.</param>
        /// <param name="store">Stores the new state, see <see cref="Authorize"/>.</param>
        /// <returns>
        /// <c>true</c> when nothing is pending any more, or <c>false</c> when the answer does not contain the pending values. Then they stay pending.
        /// </returns>
        public CryptoResult<bool> Confirm(byte[] authorization, byte[] answer, Action<byte[]> store)
        {
            return Run(() =>
            {
                WireReader reader = new(Operation.Required(authorization));
                ManagerUpdateRequest request = ManagerUpdateRequest.Read(reader, Configuration);
                reader.End();
                if (_labels.GetValueOrDefault(request.Label) is not { Pending: { } pending } counter)
                {
                    return true;
                }

                reader = new(Operation.Required(answer));
                UpdateResponse response = UpdateResponse.Read(reader, Configuration);
                reader.End();
                if (!pending.Values.Select(value => value.Signature).SequenceEqual(response.Info.Select(info => info.Signature), ByteArrayComparer.Instance))
                {
                    return false;
                }

                Change(request.Label, counter with { Pending = null }, store);
                return true;
            });
        }

        /// <summary>Stores a change before anybody can see it.</summary>
        private void Change(string label, LabelCounter next, Action<byte[]> store)
        {
            Operation.Required(store);
            LabelCounter? previous = _labels.GetValueOrDefault(label);
            _labels[label] = next;
            try
            {
                store(Export());
            }
            catch (Exception ex)
            {
                if (previous == null)
                {
                    _labels.Remove(label);
                }
                else
                {
                    _labels[label] = previous;
                }

                throw new TransparencyException(CryptoErrorCode.StorageFailed, "The state of the service operator was not stored: " + ex.Message);
            }
        }

        private CryptoResult<T> Run<T>(Func<T> action)
        {
            lock (_lock)
            {
                return Operation.Run(action);
            }
        }

        private byte[] Write(ManagerUpdateRequest request)
        {
            return WireWriter.Write(writer => request.Write(writer, Configuration));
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
        /// <param name="Pending">The last authorized values, until the log has confirmed them.</param>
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
