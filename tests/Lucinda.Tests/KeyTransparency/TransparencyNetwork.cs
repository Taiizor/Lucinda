// <copyright file="TransparencyNetwork.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using System.Text;
using Xunit;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>A log with a clock that tests can set, and helpers that send requests to it.</summary>
    internal sealed class TransparencyNetwork
    {
        private byte[]? _auditorHead;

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
            Auditor = new TransparencyAuditor(Log.Configuration, ThirdPartyKey);
            Operator = new TransparencyServiceOperator(Log.Configuration, ThirdPartyKey);
        }

        /// <summary>Initializes a new instance of the <see cref="TransparencyNetwork"/> class whose log has the same past as another one.</summary>
        public TransparencyNetwork(TransparencyNetwork other)
        {
            Now = other.Now;
            Log = other.Log;
            ThirdPartyKey = other.ThirdPartyKey;
            Auditor = other.Auditor;
            Operator = other.Operator;
            RestartLog();
        }

        /// <summary>Gets the newest signature of the auditor.</summary>
        public byte[]? AuditorHead => _auditorHead;

        /// <summary>Gets the private key of the auditor or of the service operator.</summary>
        public byte[] ThirdPartyKey { get; }

        public TransparencyAuditor Auditor { get; private set; }

        public TransparencyServiceOperator Operator { get; private set; }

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
            Auditor = Value(TransparencyAuditor.Import(Log.Configuration, ThirdPartyKey, Auditor.Export()));
            Operator = Value(TransparencyServiceOperator.Import(Log.Configuration, ThirdPartyKey, Operator.Export()));
            if (_auditorHead != null)
            {
                Value(Log.SetAuditorTreeHead(_auditorHead));
            }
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
                return Value(Log.AnswerAuthorized(Value(Operator.Authorize(received))));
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
