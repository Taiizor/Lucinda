// <copyright file="TransparencyNetwork.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
using Lucinda.KeyTransparency.Protocol;
using System.Text;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>A log with a clock that tests can set, and helpers that send requests to it.</summary>
    internal sealed class TransparencyNetwork
    {
        private byte[]? _auditorHead;
        private TransparencyServiceOperator? _operator;

        public TransparencyNetwork(TransparencyLogOptions? options = null, TransparencyDeploymentMode mode = TransparencyDeploymentMode.ContactMonitoring)
        {
            options ??= new TransparencyLogOptions();
            using AsymmetricKeyPair key = Value(TransparencyAuditor.GenerateKeyPair(options.CipherSuite));
            if (mode == TransparencyDeploymentMode.ThirdPartyAuditing)
            {
                options.AuditorPublicKey = key.PublicKey;
            }
            else if (mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                options.ServiceOperatorPublicKey = key.PublicKey;
            }

            ThirdPartyKey = [.. key.PrivateKey];
            Log = Value(TransparencyLog.Create(options, () => Now));
            Assert.Equal(mode, Log.Configuration.Mode);
            Auditor = new TransparencyAuditor(Log.Configuration, ThirdPartyKey, () => Now);
            _operator = mode == TransparencyDeploymentMode.ThirdPartyManagement ? new TransparencyServiceOperator(Log.Configuration, ThirdPartyKey) : null;
        }

        /// <summary>Initializes a new instance of the <see cref="TransparencyNetwork"/> class whose log has the same past as another one.</summary>
        public TransparencyNetwork(TransparencyNetwork other)
        {
            Now = other.Now;
            Log = other.Log;
            ThirdPartyKey = other.ThirdPartyKey;
            Auditor = other.Auditor;
            _operator = other._operator;
            _auditorHead = other._auditorHead;
            RestartLog();
        }

        /// <summary>Gets the newest signature of the auditor.</summary>
        public byte[]? AuditorHead => _auditorHead;

        /// <summary>Gets the private key of the auditor or of the service operator.</summary>
        public byte[] ThirdPartyKey { get; }

        public TransparencyAuditor Auditor { get; private set; }

        public TransparencyServiceOperator Operator => _operator!;

        public DateTimeOffset Now { get; set; } = new(2027, 1, 1, 0, 0, 0, TimeSpan.Zero);

        public TransparencyLog Log { get; private set; }

        public static T Value<T>(CryptoResult<T> result)
        {
            Assert.True(result.IsSuccess, result.IsFailure ? $"{result.ErrorCode}: {result.Error}" : null);
            return result.Value;
        }

        public static byte[] Bytes(string value)
        {
            return Encoding.UTF8.GetBytes(value);
        }

        /// <summary>Stores the log, and restores it, like a server that starts again.</summary>
        public void RestartLog()
        {
            Log = Value(TransparencyLog.Import(Log.ExportKeys(), Enumerable.Range(0, (int)Log.Size).Select(item => Log.ExportEntry((ulong)item)), () => Now));
            Auditor = Value(TransparencyAuditor.Import(Log.Configuration, ThirdPartyKey, Auditor.Export(), () => Now));
            _operator = _operator == null ? null : Value(TransparencyServiceOperator.Import(Log.Configuration, ThirdPartyKey, _operator.Export()));
            if (_auditorHead != null)
            {
                Value(Log.SetAuditorTreeHead(_auditorHead));
            }
        }

        /// <summary>
        /// Lets the service operator authorize values, and then believe that the log has stored them, although it has not. The log has to skip these versions when it gets the next values.
        /// </summary>
        /// <param name="label">The label.</param>
        /// <param name="count">The number of values that get lost. When others are pending, these get lost instead.</param>
        public void LoseVersions(string label, int count)
        {
            TransparencyRequest request = new(TransparencyRequestType.Update, null, label)
            {
                GreatestVersion = Log.GetOrCreateLabel(label).GreatestVersion,
                Values = [.. Enumerable.Repeat(Bytes("lost"), count)],
            };
            CryptoResult<byte[]> authorized = Operator.Authorize(request, _ => { }, skipLostVersions: true);

            // Somebody who reads the request can invent an answer with these signatures. The rest of it is for the user.
            byte[] lost = Value(authorized.IsSuccess ? authorized : Operator.AuthorizePending(label));
            LabelValue[] values = ManagerUpdateRequest.Read(new WireReader(lost), Log.Configuration).Values;
            UpdateResponse answer = new(new FullTreeHead(null, null), 0, 0, [], [.. values.Select(value => (new byte[16], value.Signature))], [], new CombinedTreeProof([], [], [], []));
            Assert.True(Value(Operator.Confirm(lost, WireWriter.Write(writer => answer.Write(writer, Log.Configuration)), _ => { })));
        }

        /// <summary>Lets the auditor check all new entries and sign the log.</summary>
        public void Audit()
        {
            while (Auditor.Size < Log.Size)
            {
                Value(Auditor.Process(Value(Log.ExportAuditorUpdate(Auditor.Size))));
            }

            _auditorHead = Value(Auditor.SignTreeHead());
            Assert.Equal(Log.Size, Value(Log.SetAuditorTreeHead(_auditorHead)));
        }

        public TransparencyClient CreateClient()
        {
            return new TransparencyClient(Value(TransparencyConfiguration.Import(Log.Configuration.Export())), () => Now);
        }

        public TransparencyClient Restart(TransparencyClient client)
        {
            return Value(TransparencyClient.Import(client.Configuration, client.Export(), () => Now));
        }

        public byte[] Send(TransparencyRequest request)
        {
            TransparencyRequest received = Value(TransparencyRequest.Import(request.Export()));
            if (received.Type == TransparencyRequestType.Update && Log.Configuration.Mode == TransparencyDeploymentMode.ThirdPartyManagement)
            {
                // Values that were authorized before go first. When the log has lost many versions, it needs several requests.
                while (Operator.AuthorizePending(received.Label) is { IsSuccess: true } pending)
                {
                    CryptoResult<byte[]> stored = Log.AnswerAuthorized(pending.Value);
                    Assert.True(stored.IsSuccess || stored.ErrorCode == CryptoErrorCode.InvalidArgument);
                    if (stored.IsSuccess)
                    {
                        Value(Operator.Confirm(pending.Value, stored.Value, _ => { }));
                    }
                }

                byte[] authorized = Value(Operator.Authorize(received, _ => { }));
                CryptoResult<byte[]> answer = Log.AnswerAuthorized(authorized);
                if (answer.ErrorCode == CryptoErrorCode.InvalidArgument && received.Values.Length > 0)
                {
                    authorized = Value(Operator.Authorize(received, _ => { }, skipLostVersions: true));
                    answer = Log.AnswerAuthorized(authorized);
                    if (answer.IsFailure)
                    {
                        return Send(request);
                    }
                }

                Value(Operator.Confirm(authorized, Value(answer), _ => { }));
                return answer.Value;
            }

            if (Log.Configuration.Mode == TransparencyDeploymentMode.ThirdPartyAuditing && Auditor.Size == 0)
            {
                Audit();
            }

            return Value(received.RequiresOwner ? Log.AnswerOwner(received) : Log.Answer(received));
        }

        public CryptoResult<TransparencySearchResult> TrySearch(TransparencyClient client, string label, uint? version = null)
        {
            TransparencyRequest request = Value(client.CreateSearchRequest(label, version));
            return client.ProcessSearchResponse(request, Send(request));
        }

        public TransparencySearchResult Search(TransparencyClient client, string label, uint? version = null)
        {
            return Value(TrySearch(client, label, version));
        }

        public bool Monitor(TransparencyClient client, string label)
        {
            TransparencyRequest request = Value(client.CreateMonitorRequest(label));
            return Value(client.ProcessMonitorResponse(request, Send(request)));
        }

        public long Own(TransparencyClient client, string label, ulong? start = null)
        {
            TransparencyRequest request = Value(client.CreateOwnerInitRequest(label, start));
            return Value(client.ProcessOwnerInitResponse(request, Send(request)));
        }

        public TransparencyUpdateResult Update(TransparencyClient client, string label, params string[] values)
        {
            TransparencyRequest request = Value(client.CreateUpdateRequest(label, [.. values.Select(Bytes)]));
            return Value(client.ProcessUpdateResponse(request, Send(request)));
        }

        public bool MonitorOwned(TransparencyClient client, string label)
        {
            TransparencyRequest request = Value(client.CreateOwnerMonitorRequest(label));
            return Value(client.ProcessOwnerMonitorResponse(request, Send(request)));
        }

        public int UpdateDistinguished(TransparencyClient client)
        {
            TransparencyRequest request = Value(client.CreateDistinguishedRequest());
            return Value(client.ProcessDistinguishedResponse(request, Send(request)));
        }
    }
}
