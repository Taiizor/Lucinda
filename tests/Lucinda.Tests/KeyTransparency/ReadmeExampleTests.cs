// <copyright file="ReadmeExampleTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.KeyTransparency.Internal;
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
            CheckBoth(_ => Lost);
            CheckBoth(data =>
            {
                // Another part of the application uses the same client before the answer arrives.
                CryptoResult<byte[]> answer = Ask(data);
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

        /// <summary>
        /// Alice comes back after a long time, the log proves a part of the past with every answer, and some answers get lost. The client keeps what was proven already, also while there are versions that
        /// nothing has proven yet.
        /// </summary>
        [Fact]
        public void LostAnswers_DoNotStopTheProgress()
        {
            TransparencyNetwork network = new(new TransparencyLogOptions { ReasonableMonitoringWindow = TimeSpan.FromHours(1) });
            TransparencyClient alice = network.CreateClient();
            network.Own(alice, "alice");
            network.Update(alice, "alice", "key of alice");
            for (int hour = 0; hour < 1400; hour++)
            {
                // Another device publishes the same key again.
                network.Now += TimeSpan.FromHours(1);
                Value(hour >= 1300 && hour % 20 == 0 ? network.Log.Publish([new("alice", Key)]) : network.Log.Refresh());
            }

            Random random = new(1);
            int attempts = 1;
            while (!CheckLog(alice, Ask, Key, alarm => Assert.Fail(alarm)))
            {
                // It needs more than 100 when it forgets something after every lost answer.
                Assert.InRange(++attempts, 2, 40);
            }

            Assert.True(attempts > 1);

            CryptoResult<byte[]> Ask(byte[] data) => random.Next(5) == 0 ? Lost : AskDirectly(network.Log, data);
        }

        /// <summary>
        /// Somebody on the way adds a version to an honest answer, and nothing proves the number yet. The log then refuses every request that mentions it. Alice must not be locked out of her own name.
        /// </summary>
        [Theory]
        [InlineData(TransparencyDeploymentMode.ContactMonitoring)]
        [InlineData(TransparencyDeploymentMode.ThirdPartyManagement)]
        public void InventedVersion_DoesNotLockTheOwner(TransparencyDeploymentMode mode)
        {
            int accepted = 0;
            for (int hours = 1; hours < 60; hours++)
            {
                TransparencyNetwork network = new(mode: mode);
                TransparencyClient alice = network.CreateClient();
                TransparencyClient otherDevice = network.CreateClient();
                network.Own(alice, "alice");
                network.Update(alice, "alice", "key of alice");
                Wait(network, hours);
                network.Own(otherDevice, "alice");
                network.Update(otherDevice, "alice");
                network.Update(otherDevice, "alice", "key of alice");
                Wait(network, 26);
                TransparencyRequest request = Value(alice.CreateUpdateRequest("alice"));
                UpdateResponse answer = UpdateResponse.Read(new WireReader(network.Send(request)), alice.Configuration);
                UpdateResponse changed = mode == TransparencyDeploymentMode.ContactMonitoring
                    ? answer with { Values = [.. answer.Values, Key], Info = [.. answer.Info, (new byte[16], [])] }
                    : answer with { SkippedVersions = 2, Values = [], Info = [] };
                if (alice.ProcessUpdateResponse(request, WireWriter.Write(writer => changed.Write(writer, alice.Configuration))).IsFailure)
                {
                    continue;
                }

                accepted++;
                Assert.False(CheckLog(alice, Ask, Key, alarm => Assert.Fail(alarm)));
                Assert.True(CheckLog(alice, Ask, Key, alarm => Assert.Fail(alarm)));
                Assert.Equal(1u, Value(alice.CreateUpdateRequest("alice")).GreatestVersion);
                Assert.True(network.Update(alice, "alice", "new key").IsOwnUpdate);

                CryptoResult<byte[]> Ask(byte[] data)
                {
                    TransparencyRequest item = Value(TransparencyRequest.Import(data));
                    return item.Type == TransparencyRequestType.Update && mode == TransparencyDeploymentMode.ThirdPartyManagement
                        ? AnswerUpdate(network.Operator, item, network.Log.AnswerAuthorized, _ => { })
                        : AnswerRequest(network.Log, data, "alice");
                }
            }

            Assert.True(accepted > 0);

            static void Wait(TransparencyNetwork network, int hours)
            {
                for (; hours > 0; hours--)
                {
                    network.Now += TimeSpan.FromHours(1);
                    Value(network.Log.Refresh());
                }
            }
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
            Assert.False(Publish(alice, account, _ => Lost));
            Assert.False(Publish(alice, account, data => requests++ == 1 ? Lost : AskAsAlice(data)));
            Value(network.Log.Publish([new("alice", Bytes("key from before"))]));
            Assert.True(Publish(alice, account, AskAsAlice));
            Assert.True(Publish(alice, account, AskAsAlice));
            Assert.Equal(devices.GetTransparencyValue(), network.Search(bob, "alice").Value);

            Assert.False(AddContact(bob, contact, devices, claim, _ => Lost));
            Assert.False(AddContact(bob, contact, Value(stranger.GetDeviceList()), Value(stranger.ClaimName("alice")), AskAsBob));
            Assert.Empty(contact.ListContacts());
            Assert.True(AddContact(bob, contact, devices, claim, AskAsBob));
            Assert.True(AddContact(bob, contact, devices, claim, AskAsBob));
            Assert.Equal(["alice"], contact.ListContacts());

            // Bob may search, but not change the name.
            Assert.Equal(CryptoErrorCode.InvalidArgument, AskAsBob(Value(alice.CreateUpdateRequest("alice", Bytes("wrong key"))).Export()).ErrorCode);
            Assert.Equal(CryptoErrorCode.InvalidFormat, AskAsBob([1, 2, 3]).ErrorCode);

            CryptoResult<byte[]> AskAsAlice(byte[] data) => AnswerRequest(network.Log, data, "alice");
            CryptoResult<byte[]> AskAsBob(byte[] data) => AnswerRequest(network.Log, data, "bob");
        }

        [Fact]
        public void UpdateAndExport_ShowsAnotherHistory()
        {
            Wait(50);
            byte[] head = UpdateAndExport(_alice, Ask, _alarms.Add)!;
            Assert.Null(UpdateAndExport(_bob, _ => Lost, _alarms.Add));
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

            CryptoResult<byte[]> AskOperator(byte[] data)
            {
                TransparencyRequest request = Value(TransparencyRequest.Import(data));
                return request.Type != TransparencyRequestType.Update
                    ? AnswerRequest(network.Log, data, "alice")
                    : AnswerUpdate(network.Operator, request, AskLog, item => state = item);
            }

            // Every third request gets lost, and every third answer.
            CryptoResult<byte[]> AskLog(byte[] data)
            {
                int kind = isOnline ? 0 : requests++ % 3;
                CryptoResult<byte[]> answer = kind == 1 ? Lost : network.Log.AnswerAuthorized(data);
                return kind == 0 ? answer : Lost;
            }
        }

        /// <summary>
        /// The service operator and the log crash and restart at any point, messages between them are late, get lost or are answered by somebody else, and the storage fails. No version ever gets two values,
        /// and the owner can always change the label in the end.
        /// </summary>
        [Theory]
        [InlineData(1)]
        [InlineData(2)]
        [InlineData(3)]
        public void ServiceOperator_NeverLocksALabelOrSignsTwice(int part)
        {
            for (int run = 0; run < 15; run++)
            {
                Random random = new((part * 1000) + run);
                TransparencyNetwork network = new(mode: TransparencyDeploymentMode.ThirdPartyManagement);
                TransparencyLog log = network.Log;
                TransparencyServiceOperator serviceOperator = network.Operator;
                byte[] keys = log.ExportKeys();
                List<byte[]> entries = [log.ExportEntry(0)];
                byte[] state = serviceOperator.Export();
                Dictionary<uint, byte[]> signed = [];
                List<byte[]> late = [];
                TransparencyClient[] devices = [network.CreateClient(), network.CreateClient()];
                Array.ForEach(devices, device => network.Own(device, "alice"));
                bool isQuiet = false;
                for (int step = 0; step < 50; step++)
                {
                    TryUpdate(devices[random.Next(2)], $"key {step}");
                }

                isQuiet = true;
                Restart();
                int attempts = 0;
                while (!TryUpdate(devices[0], "last key"))
                {
                    Assert.True(++attempts < 100, $"Run {run}: the label is locked.");
                }

                bool TryUpdate(TransparencyClient client, string key)
                {
                    try
                    {
                        TransparencyRequest request = Value(client.CreateUpdateRequest("alice", Bytes(key)));
                        CryptoResult<byte[]> answer = AnswerUpdate(serviceOperator, request, AskLog, Store);
                        MayCrash();
                        return answer.IsSuccess && client.ProcessUpdateResponse(request, answer.Value) is { IsSuccess: true } update && update.Value.IsOwnUpdate;
                    }
                    catch (OperationCanceledException)
                    {
                        Restart();
                        return false;
                    }
                }

                void Restart()
                {
                    serviceOperator = Value(TransparencyServiceOperator.Import(log.Configuration, network.ThirdPartyKey, state));
                    log = Value(TransparencyLog.Import(keys, entries, () => network.Now));
                }

                bool Happens(int chance)
                {
                    return !isQuiet && random.Next(chance) == 0;
                }

                void MayCrash()
                {
                    if (Happens(12))
                    {
                        throw new OperationCanceledException();
                    }
                }

                void Store(byte[] data)
                {
                    if (Happens(6))
                    {
                        throw new IOException("The disk is full.");
                    }

                    state = data;
                }

                CryptoResult<byte[]> AskLog(byte[] data)
                {
                    MayCrash();
                    network.Now += TimeSpan.FromSeconds(1);
                    if (Happens(6))
                    {
                        late.Add(data);
                        return Lost;
                    }

                    if (late.Count > 0 && Happens(3))
                    {
                        Receive(late[random.Next(late.Count)]);
                    }

                    if (Happens(8))
                    {
                        return CryptoResult<byte[]>.Success([1, 2, 3]);
                    }

                    CryptoResult<byte[]> answer = Receive(data);
                    MayCrash();
                    return Happens(6) ? Lost : answer;
                }

                CryptoResult<byte[]> Receive(byte[] data)
                {
                    ManagerUpdateRequest request = ManagerUpdateRequest.Read(new WireReader(data), log.Configuration);
                    for (int i = 0; i < request.Values.Length; i++)
                    {
                        uint version = request.SignedVersion + (uint)i;
                        Assert.Equal(signed.GetValueOrDefault(version, request.Values[i].Value), request.Values[i].Value);
                        signed[version] = request.Values[i].Value;
                    }

                    CryptoResult<byte[]> answer = log.AnswerAuthorized(data);
                    while ((ulong)entries.Count < log.Size)
                    {
                        entries.Add(log.ExportEntry((ulong)entries.Count));
                    }

                    return answer;
                }
            }
        }

        private static CryptoResult<byte[]> Lost => CryptoResult<byte[]>.Failure("Lost", CryptoErrorCode.General);

        private static AccountMessaging CreateAccount()
        {
            AccountMessaging account = new(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            Value(account.CreateAccount());
            return account;
        }

        private bool CheckBoth(Func<byte[], CryptoResult<byte[]>> ask)
        {
            bool isChecked = CheckLog(_alice, ask, Key, _alarms.Add) & CheckLog(_bob, ask, Key, _alarms.Add);
            Assert.Empty(_alarms);
            return isChecked;
        }

        private CryptoResult<byte[]> Ask(byte[] data) => AskDirectly(_network.Log, data);

        /// <summary>The example for the server writes all entries to the console with every request, which takes minutes in a browser when the log is long.</summary>
        private static CryptoResult<byte[]> AskDirectly(TransparencyLog log, byte[] data)
        {
            TransparencyRequest request = Value(TransparencyRequest.Import(data));
            return request.RequiresOwner ? log.AnswerOwner(request) : log.Answer(request);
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
        private static CryptoResult<byte[]> AnswerRequest(TransparencyLog log, byte[] data, string? signedInUser)
        {
            CryptoResult<TransparencyRequest> request = TransparencyRequest.Import(data);
            if (request.IsFailure)
            {
                return CryptoResult<byte[]>.Failure(request.Error!, request.ErrorCode);
            }

            // Only the owner of a name may change it. The server has to know who has sent the request.
            CryptoResult<byte[]> answer = request.Value.Label == signedInUser ? log.AnswerOwner(request.Value) : log.Answer(request.Value);

            // Store all new entries before the answer leaves the server, or before an auditor gets them: a log that forgets an entry looks dishonest.
            for (ulong position = CountStoredEntries(); position < log.Size; position++)
            {
                StoreEntry(position, log.ExportEntry(position));
            }

            // An error is normal, for example when somebody asks for a name that does not exist, or when an owner asks for news and there are none.
            return answer;
        }

        private static ulong CountStoredEntries() => 0;
        private static void StoreEntry(ulong position, byte[] entry) => Console.WriteLine($"{position}: {entry.Length} bytes");

        private static bool Publish(TransparencyClient client, AccountMessaging account, Func<byte[], CryptoResult<byte[]>> askLog)
        {
            if (!client.OwnedLabels.Contains("alice"))
            {
                TransparencyRequest start = client.CreateOwnerInitRequest("alice").Value;
                if (askLog(start.Export()) is not { IsSuccess: true } state || client.ProcessOwnerInitResponse(start, state.Value).IsFailure)
                {
                    return false;
                }
            }

            byte[] key = account.GetDeviceList().Value.GetTransparencyValue();
            for (int attempt = 0; attempt < 10; attempt++)
            {
                TransparencyRequest request = client.CreateUpdateRequest("alice", key).Value;
                if (askLog(request.Export()) is not { IsSuccess: true } answer || client.ProcessUpdateResponse(request, answer.Value) is not { IsSuccess: true } update)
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

        private static bool AddContact(TransparencyClient client, AccountMessaging account, DeviceList devicesFromServer, NameClaim claimFromServer, Func<byte[], CryptoResult<byte[]>> askLog)
        {
            TransparencyRequest request = client.CreateSearchRequest("alice").Value;
            return askLog(request.Export()) is { IsSuccess: true } answer
                && client.ProcessSearchResponse(request, answer.Value) is { IsSuccess: true } found
                && account.SetProvenDevices("alice", devicesFromServer, claimFromServer, found.Value).IsSuccess;
        }

        private static bool CheckLog(TransparencyClient client, Func<byte[], CryptoResult<byte[]>> askLog, byte[] ownKey, Action<string> alarm)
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
                    if (askLog(request.Export()) is { IsSuccess: true } news && Check(client.ProcessUpdateResponse(request, news.Value), label, alarm) is { IsSuccess: true } update
                        && update.Value.Versions.Any(version => !version.Value.SequenceEqual(ownKey)))
                    {
                        alarm($"There is another key for {label}. Did you create a new account?");
                    }

                    request = client.CreateOwnerMonitorRequest(label).Value;
                    CryptoResult<byte[]> proof = askLog(request.Export());
                    if (proof.ErrorCode == CryptoErrorCode.InvalidArgument)
                    {
                        // The log refuses the request, for example because somebody on the way has invented a version in an earlier answer.
                        client.ForgetUnprovenVersions(label);
                    }

                    if (proof.IsFailure || Check(client.ProcessOwnerMonitorResponse(request, proof.Value), label, alarm) is not { IsSuccess: true } monitored)
                    {
                        // Without an answer, or after an error, try it again later.
                        break;
                    }

                    isComplete = monitored.Value;
                }

                // What contacts see now. This repeats the alarm until the key is right again.
                TransparencyRequest search = client.CreateSearchRequest(label).Value;
                if (askLog(search.Export()) is { IsSuccess: true } answer && Check(client.ProcessSearchResponse(search, answer.Value), label, alarm) is { IsSuccess: true } current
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
                isEverythingChecked &= askLog(request.Export()) is { IsSuccess: true } proof && Check(client.ProcessMonitorResponse(request, proof.Value), label, alarm).IsSuccess;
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

        private static byte[]? UpdateAndExport(TransparencyClient client, Func<byte[], CryptoResult<byte[]>> askLog, Action<string> alarm)
        {
            // Once a day. This is the same for all users, and does not reveal anything.
            TransparencyRequest request = client.CreateDistinguishedRequest().Value;
            if (askLog(request.Export()) is not { IsSuccess: true } answer)
            {
                return null;
            }

            if (client.ProcessDistinguishedResponse(request, answer.Value).ErrorCode == CryptoErrorCode.AuthenticationFailed)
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

        private static CryptoResult<byte[]> AnswerUpdate(TransparencyServiceOperator serviceOperator, TransparencyRequest request, Func<byte[], CryptoResult<byte[]>> askLog, Action<byte[]> store)
        {
            // What was signed before has to be stored first, because nobody may get another value for the same version.
            if (serviceOperator.AuthorizePending(request.Label) is { IsSuccess: true } pending
                && (askLog(pending.Value) is not { IsSuccess: true } stored || serviceOperator.Confirm(pending.Value, stored.Value, store) is not { IsSuccess: true, Value: true }))
            {
                return CryptoResult<byte[]>.Failure("An earlier update is not complete.", CryptoErrorCode.General);
            }

            // The operator calls store before it signs anything.
            CryptoResult<byte[]> authorized = serviceOperator.Authorize(request, store);
            if (authorized.IsFailure)
            {
                return authorized;
            }

            // The log answers AnswerAuthorized(authorized).
            CryptoResult<byte[]> answer = askLog(authorized.Value);
            if (answer.ErrorCode == CryptoErrorCode.InvalidArgument)
            {
                // The log refuses it. This is normal when the user only asks for news. Otherwise it has lost versions, and has to skip them.
                authorized = serviceOperator.Authorize(request, store, skipLostVersions: true);
                answer = authorized.IsSuccess ? askLog(authorized.Value) : answer;
            }

            if (answer.IsSuccess)
            {
                serviceOperator.Confirm(authorized.Value, answer.Value, store);
            }

            return answer;
        }
    }
}
