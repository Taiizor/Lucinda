// <copyright file="ReadmeExampleTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Protocol;
using Lucinda.KeyTransparency.Server;
using Lucinda.Protocol.Accounts;
using Lucinda.Providers;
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
            Assert.NotEmpty(_alarms);
            Assert.All(_alarms, alarm => Assert.Contains(lies ? "not proven" : "another key", alarm, StringComparison.Ordinal));

            // The alarm comes back every day until the key is right again.
            _alarms.Clear();
            Wait(24);
            CheckLog(_alice, Ask, Key, _alarms.Add);
            Assert.NotEmpty(_alarms);
        }

        /// <summary>The same user starts again on the same device, without a network from time to time.</summary>
        [Fact]
        public void PublishAndAddContact_CanBeRepeated()
        {
            using AccountMessaging account = CreateAccount();
            using AccountMessaging contact = CreateAccount();
            using AccountMessaging stranger = CreateAccount();
            TransparencyNetwork network = new();
            TransparencyClient alice = network.CreateClient();
            TransparencyClient bob = network.CreateClient();
            DeviceList devices = Value(account.GetDeviceList());
            NameClaim claim = Value(account.ClaimName("alice"));
            int requests = 0;
            Assert.False(AddContact(bob, contact, devices, claim, AskAsBob));
            Assert.False(Publish(alice, account, _ => null));
            Assert.False(Publish(alice, account, data => requests++ == 1 ? null : AskAsAlice(data)));
            Value(network.Log.Publish([new("alice", Bytes("key from before"))]));
            Assert.True(Publish(alice, account, AskAsAlice));
            Assert.True(Publish(alice, account, AskAsAlice));
            Assert.Equal(devices.GetTransparencyValue(), network.Search(bob, "alice").Value);

            Assert.False(AddContact(bob, contact, devices, claim, _ => null));
            Assert.False(AddContact(bob, contact, Value(stranger.GetDeviceList()), Value(stranger.ClaimName("alice")), AskAsBob));
            Assert.Empty(contact.ListContacts());
            Assert.True(AddContact(bob, contact, devices, claim, AskAsBob));
            Assert.True(AddContact(bob, contact, devices, claim, AskAsBob));
            Assert.Equal(["alice"], contact.ListContacts());

            // Bob may search, but not change the name.
            Assert.Null(AskAsBob(Value(alice.CreateUpdateRequest("alice", Bytes("wrong key"))).Export()));
            Assert.Null(AskAsBob([1, 2, 3]));

            byte[]? AskAsAlice(byte[] data) => AnswerRequest(network.Log, data, "alice");
            byte[]? AskAsBob(byte[] data) => AnswerRequest(network.Log, data, "bob");
        }

        [Fact]
        public void UpdateAndExport_ShowsAnotherHistory()
        {
            Wait(50);
            byte[] head = UpdateAndExport(_alice, Ask, _alarms.Add)!;
            Assert.Null(UpdateAndExport(_bob, _ => null, _alarms.Add));
            Compare(_bob, head, _alarms.Add);
            Assert.NotNull(UpdateAndExport(_bob, Ask, _alarms.Add));
            Compare(_bob, head, _alarms.Add);
            Assert.Empty(_alarms);
            TransparencyNetwork other = new() { Now = _network.Now };
            for (int i = 0; i < 100; i++)
            {
                Value(other.Log.Refresh());
            }

            Assert.Null(UpdateAndExport(_bob, data => AnswerRequest(other.Log, data, null), _alarms.Add));
        }

        /// <summary>The connection between the service operator and the log breaks in any place, and two devices change the name at the same time.</summary>
        [Fact]
        public void ServiceOperator_CanGoOnAfterLostAnswers()
        {
            TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
            TransparencyClient[] devices = [network.CreateClient(), network.CreateClient()];
            byte[] state = [];
            int requests = 0;
            bool isOnline = false;
            for (int i = 0; i < 30; i++)
            {
                isOnline = i >= 25;
                foreach (TransparencyClient client in devices)
                {
                    using AccountMessaging account = CreateAccount();
                    bool isPublished = Publish(client, account, AskOperator);
                    for (int attempt = 0; isOnline && !isPublished; attempt++)
                    {
                        // The device gets to know everything that the other one has published in the meantime, in some steps.
                        Assert.True(attempt < 10);
                        isPublished = Publish(client, account, AskOperator);
                    }

                    TransparencyServiceOperator restored = Value(TransparencyServiceOperator.Import(network.Log.Configuration, network.ThirdPartyKey, state));
                    Assert.Equal(state, restored.Export());
                }
            }

            Assert.True(CheckLog(devices[1], AskOperator, network.Search(devices[0], "alice").Value, alarm => Assert.Fail(alarm)));
            Assert.True(network.Log.GetOrCreateLabel("alice").Versions.TrueForAll(version => version.Value != null));

            byte[]? AskOperator(byte[] data)
            {
                TransparencyRequest request = Value(TransparencyRequest.Import(data));
                return request.Type != TransparencyRequestType.Update
                    ? AnswerRequest(network.Log, data, "alice")
                    : AnswerUpdate(network.Operator, request, AskLog, item => state = item);
            }

            // Every third request gets lost, and every third answer.
            byte[]? AskLog(byte[] data)
            {
                int kind = isOnline ? 0 : requests++ % 3;
                CryptoResult<byte[]> answer = kind == 1 ? CryptoResult<byte[]>.Failure("Lost", CryptoErrorCode.General) : network.Log.AnswerAuthorized(data);
                return kind == 0 && answer.IsSuccess ? answer.Value : null;
            }
        }

        private static AccountMessaging CreateAccount()
        {
            AccountMessaging account = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            Value(account.CreateAccount());
            return account;
        }

        private bool CheckBoth(Func<byte[], byte[]?> ask)
        {
            bool isChecked = CheckLog(_alice, ask, Key, _alarms.Add) & CheckLog(_bob, ask, Key, _alarms.Add);
            Assert.Empty(_alarms);
            return isChecked;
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

        // The rest are the examples without any change. Another test compares them with the README.
        private static byte[]? AnswerRequest(TransparencyLog log, byte[] data, string? signedInUser)
        {
            CryptoResult<TransparencyRequest> request = TransparencyRequest.Import(data);
            if (request.IsFailure)
            {
                return null;
            }

            // Only the owner of a name may change it. The server has to know who has sent the request.
            CryptoResult<byte[]> answer = request.Value.Label == signedInUser ? log.AnswerOwner(request.Value) : log.Answer(request.Value);

            // Store all new entries before the answer leaves the server, or before an auditor gets them: a log that forgets an entry looks dishonest.
            for (ulong position = CountStoredEntries(); position < log.Size; position++)
            {
                StoreEntry(position, log.ExportEntry(position));
            }

            // An error is normal, for example when somebody asks for a name that does not exist, or when an owner asks for news and there are none.
            return answer.IsSuccess ? answer.Value : null;
        }

        private static ulong CountStoredEntries() => 0;
        private static void StoreEntry(ulong position, byte[] entry) => Console.WriteLine($"{position}: {entry.Length} bytes");

        private static bool Publish(TransparencyClient client, AccountMessaging account, Func<byte[], byte[]?> askLog)
        {
            if (!client.OwnedLabels.Contains("alice"))
            {
                TransparencyRequest start = client.CreateOwnerInitRequest("alice").Value;
                if (askLog(start.Export()) is not { } state || client.ProcessOwnerInitResponse(start, state).IsFailure)
                {
                    return false;
                }
            }

            byte[] key = account.GetDeviceList().Value.GetTransparencyValue();
            for (int attempt = 0; attempt < 10; attempt++)
            {
                TransparencyRequest request = client.CreateUpdateRequest("alice", key).Value;
                if (askLog(request.Export()) is not { } answer || client.ProcessUpdateResponse(request, answer) is not { IsSuccess: true } update)
                {
                    return false;
                }

                if (update.Value.IsOwnUpdate)
                {
                    // Now call CheckLog, which shows whether the key is really there.
                    return true;
                }

                Console.WriteLine("The name already has another key. Did you have an account before?");
            }

            return false;
        }

        private static bool AddContact(TransparencyClient client, AccountMessaging account, DeviceList devicesFromServer, NameClaim claimFromServer, Func<byte[], byte[]?> askLog)
        {
            TransparencyRequest request = client.CreateSearchRequest("alice").Value;
            return askLog(request.Export()) is { } answer
                && client.ProcessSearchResponse(request, answer) is { IsSuccess: true } found
                && account.SetProvenDevices("alice", devicesFromServer, claimFromServer, found.Value).IsSuccess;
        }

        private static bool CheckLog(TransparencyClient client, Func<byte[], byte[]?> askLog, byte[] ownKey, Action<string> alarm)
        {
            bool isEverythingChecked = true;

            // The own names: is there a key that this user has not published?
            foreach (string label in client.OwnedLabels)
            {
                // One answer contains only some of the proofs, so this can take several rounds after the holidays.
                bool isComplete = false;
                for (int round = 0; round < 100 && !isComplete; round++)
                {
                    TransparencyRequest request = client.CreateUpdateRequest(label).Value;
                    if (askLog(request.Export()) is { } news && Check(client.ProcessUpdateResponse(request, news), label, alarm) is { IsSuccess: true } update
                        && update.Value.Versions.Any(version => !version.Value.SequenceEqual(ownKey)))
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

                // What contacts see now. This repeats the alarm until the key is right again.
                TransparencyRequest search = client.CreateSearchRequest(label).Value;
                if (askLog(search.Export()) is { } answer && Check(client.ProcessSearchResponse(search, answer), label, alarm) is { IsSuccess: true } current
                    && !current.Value.Value.SequenceEqual(ownKey))
                {
                    alarm($"There is another key for {label}. Did you create a new account?");
                }

                isEverythingChecked &= isComplete;
            }

            // The contacts whose keys are so new that they may not have checked them yet
            foreach (string label in client.MonitoredLabels)
            {
                TransparencyRequest request = client.CreateMonitorRequest(label).Value;
                isEverythingChecked &= askLog(request.Export()) is { } proof && Check(client.ProcessMonitorResponse(request, proof), label, alarm).IsSuccess;
            }

            return isEverythingChecked;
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

        private static byte[]? UpdateAndExport(TransparencyClient client, Func<byte[], byte[]?> askLog, Action<string> alarm)
        {
            // Once a day. This is the same for all users, and does not reveal anything.
            TransparencyRequest request = client.CreateDistinguishedRequest().Value;
            if (askLog(request.Export()) is not { } answer)
            {
                return null;
            }

            if (client.ProcessDistinguishedResponse(request, answer).ErrorCode == CryptoErrorCode.AuthenticationFailed)
            {
                alarm("The log does not continue what it has shown before.");
                return null;
            }

            return client.ExportDistinguishedHead();
        }

        private static void Compare(TransparencyClient client, byte[] headOfAContact, Action<string> alarm)
        {
            if (client.CompareDistinguishedHead(headOfAContact).ErrorCode == CryptoErrorCode.AuthenticationFailed)
            {
                alarm("The log shows this contact something else, or one of you was not online for a long time.");
            }
        }

        private static byte[]? AnswerUpdate(TransparencyServiceOperator serviceOperator, TransparencyRequest request, Func<byte[], byte[]?> askLog, Action<byte[]> store)
        {
            CryptoResult<byte[]> authorized = serviceOperator.Authorize(request);
            if (authorized.ErrorCode == CryptoErrorCode.General)
            {
                // The answer to an earlier update got lost. The values have to be stored first, because nobody may get other ones for the same version.
                if (serviceOperator.AuthorizePending(request.Label) is not { IsSuccess: true } pending || askLog(pending.Value) == null)
                {
                    return null;
                }

                serviceOperator.Confirm(pending.Value);
                authorized = serviceOperator.Authorize(request);
            }

            if (authorized.IsFailure)
            {
                return null;
            }

            // Store this before the log can get it.
            store(serviceOperator.Export());

            // The log answers AnswerAuthorized(authorized). The user checks the answer, and sends the same request again when it contains a version of somebody else.
            byte[]? answer = askLog(authorized.Value);
            if (answer != null)
            {
                serviceOperator.Confirm(authorized.Value);
                store(serviceOperator.Export());
            }

            return answer;
        }
    }
}
