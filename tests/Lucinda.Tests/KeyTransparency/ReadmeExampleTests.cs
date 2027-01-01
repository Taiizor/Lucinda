// <copyright file="ReadmeExampleTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Xunit;
using static Lucinda.Tests.KeyTransparency.TransparencyNetwork;

namespace Lucinda.Tests.KeyTransparency
{
    /// <summary>Many applications will copy the example for monitoring from the README. It has to notice attacks, and must not cry wolf.</summary>
    public class ReadmeExampleTests
    {
        private static readonly byte[] Key = Bytes("key of alice");
        private readonly TransparencyNetwork _network = new();
        private readonly TransparencyClient _alice;
        private readonly TransparencyClient _bob;
        private readonly List<string> _alarms = [];

        public ReadmeExampleTests()
        {
            _alice = _network.CreateClient();
            _bob = _network.CreateClient();
            _network.Own(_alice, "alice");
            _network.Update(_alice, "alice", "key of alice");
        }

        [Theory]
        [InlineData(1)]
        [InlineData(25)]
        [InlineData(60)]
        public void HonestLog_CausesNoAlarm(int days)
        {
            _network.Search(_bob, "alice");
            CheckBoth(Ask);
            Wait(24 * days);
            CheckBoth(Ask);
            Assert.Empty(_bob.MonitoredLabels);

            // Nothing is left to do for Alice.
            Assert.True(_network.MonitorOwned(_alice, "alice"));
        }

        [Fact]
        public void NoNetworkAndOtherRequests_CauseNoAlarm()
        {
            Wait(31);
            _network.Update(_alice, "alice", "key of alice");
            _network.Search(_bob, "alice");
            Wait(1);
            CheckBoth(_ => null);
            CheckBoth(data =>
            {
                // Another part of the application uses the same client before the answer arrives.
                byte[]? answer = Ask(data);
                _network.Now += TimeSpan.FromSeconds(1);
                Value(_network.Log.Refresh());
                _network.Search(_bob, "alice");
                _network.Search(_alice, "alice");
                return answer;
            });
            CheckBoth(Ask);
        }

        /// <summary>The operator publishes another key, and tells Alice that it is a harmless one.</summary>
        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void WrongKey_CausesAnAlarmAtOnce(bool lies)
        {
            Wait(31);
            CheckBoth(Ask);
            Value(_network.Log.Publish([new("alice", Bytes("key of the operator"))]));
            if (lies)
            {
                LabelData label = _network.Log.GetOrCreateLabel("alice");
                label.Versions[1] = label.Versions[1] with { Value = new LabelValue(Key, []) };
            }

            CheckLog(_alice, Ask, Key, _alarms.Add);
            Assert.Contains(lies ? "not proven" : "another key", Assert.Single(_alarms.Distinct()), StringComparison.Ordinal);
        }

        private void CheckBoth(Func<byte[], byte[]?> ask)
        {
            CheckLog(_alice, ask, Key, _alarms.Add);
            CheckLog(_bob, ask, Key, _alarms.Add);
            Assert.Empty(_alarms);
        }

        private byte[]? Ask(byte[] data)
        {
            TransparencyRequest request = Value(TransparencyRequest.Import(data));
            CryptoResult<byte[]> answer = request.RequiresOwner ? _network.Log.AnswerOwner(request) : _network.Log.Answer(request);
            return answer.IsSuccess ? answer.Value : null;
        }

        private void Wait(int hours)
        {
            for (; hours > 0; hours--)
            {
                _network.Now += TimeSpan.FromHours(1);
                Value(_network.Log.Refresh());
            }
        }

        // The rest is the example without any change.
        private static void CheckLog(TransparencyClient client, Func<byte[], byte[]?> askLog, byte[] ownValue, Action<string> alarm)
        {
            // The own names: is there a key that this user has not published?
            foreach (string label in client.OwnedLabels)
            {
                // One answer contains only some of the proofs, so this can take several rounds after the holidays.
                bool isComplete = false;
                for (int round = 0; round < 100 && !isComplete; round++)
                {
                    TransparencyRequest request = client.CreateUpdateRequest(label).Value;
                    if (askLog(request.Export()) is { } news && Check(client.ProcessUpdateResponse(request, news), label, alarm) is { IsSuccess: true } update
                        && update.Value.Versions.Any(version => !version.Value.SequenceEqual(ownValue)))
                    {
                        alarm($"There is another key for {label}. Did you create a new account?");
                    }

                    request = client.CreateOwnerMonitorRequest(label).Value;
                    if (askLog(request.Export()) is not { } proof || Check(client.ProcessOwnerMonitorResponse(request, proof), label, alarm) is not { IsSuccess: true } monitored)
                    {
                        // Without a network, or after an error, try it again later.
                        break;
                    }

                    isComplete = monitored.Value;
                }
            }

            // The contacts whose keys are so new that they may not have checked them yet
            foreach (string label in client.MonitoredLabels)
            {
                TransparencyRequest request = client.CreateMonitorRequest(label).Value;
                if (askLog(request.Export()) is { } proof)
                {
                    Check(client.ProcessMonitorResponse(request, proof), label, alarm);
                }
            }
        }

        private static CryptoResult<T> Check<T>(CryptoResult<T> result, string label, Action<string> alarm)
        {
            // Other errors have harmless reasons, for example when another part of the application has used the client in the meantime.
            if (result.ErrorCode == CryptoErrorCode.AuthenticationFailed)
            {
                alarm($"The log has not proven the key of {label}: {result.Error}");
            }

            return result;
        }
    }
}
