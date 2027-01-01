// <copyright file="AsyncTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run on .NET 6 and in browsers, without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>The asynchronous methods, with a storage that takes a while.</summary>
    public class AsyncTests
    {
        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public async Task Conversation_WorksAndSurvivesARestart(CipherSuite suite, string provider)
        {
            AsyncTestStorage aliceStorage = new();
            SecureMessagingOptions aliceOptions = Options(aliceStorage, suite, provider);
            SecureMessaging alice = await SecureMessaging.OpenAsync(aliceOptions);
            await using SecureMessaging bob = await SecureMessaging.OpenAsync(Options(new AsyncTestStorage(), suite, provider));
            (await alice.CreateIdentityAsync()).Ok();
            (await bob.CreateIdentityAsync()).Ok();
            (await alice.InitializeSessionAsync("bob", (await bob.CreatePreKeyBundleAsync()).Ok())).Ok();
            Assert.Equal("Hi", (await bob.ReceiveMessageAsync("alice", (await alice.SendMessageAsync("bob", "Hi")).Ok())).Ok());
            Assert.Equal([1], (await alice.ReceiveDataAsync("bob", (await bob.SendMessageAsync("alice", [1])).Ok())).Ok());
            (await alice.VerifySafetyNumberAsync("bob", bob.GetSafetyNumber("alice").Ok())).Ok();

            await alice.DisposeAsync();
            alice = await SecureMessaging.OpenAsync(aliceOptions);
            Assert.True(alice.HasIdentity);
            Assert.True(alice.IsVerified("bob"));
            SealedMessage message = (await bob.ReceiveSealedAsync((await alice.SendMessageAsync("bob", [2])).Ok())).Ok();
            Assert.Equal("alice", message.PeerId);
            Assert.Equal([2], message.Data);
            (await alice.RotateSignedPreKeyAsync()).Ok();
            Assert.Equal(3, (await alice.CreatePreKeyPublicationAsync(3)).Ok().RemainingOneTimePreKeys);
            Assert.True((await alice.DeleteSessionAsync("bob")).Ok());
            Assert.True((await alice.ForgetPeerAsync("bob")).Ok());
            Assert.Empty(alice.ListPeers());
            await alice.DisposeAsync();
        }

        [Fact]
        public async Task Storage_CanBecomeAsynchronousLater()
        {
            TestStorage storage = new();
            using MessagingUser alice = new(storage: storage);
            using MessagingUser bob = new();
            alice.Connect("alice", bob, "bob");
            await using SecureMessaging same = await SecureMessaging.OpenAsync(Options(new AsyncTestStorage(storage)));
            Assert.Equal("Hi", bob.Messaging.ReceiveMessage("alice", (await same.SendMessageAsync("bob", "Hi")).Ok()).Ok());

            // The first instance has lost the storage.
            alice.Messaging.SendMessage("bob", "x").Fails(CryptoErrorCode.StorageFailed);
        }

        [Fact]
        public async Task OpenAsync_WorksWithoutAnAsynchronousStorage()
        {
            await using SecureMessaging memory = await SecureMessaging.OpenAsync(new SecureMessagingOptions { CryptoProvider = TestSetup.DefaultProvider });
            memory.CreateIdentity().Ok();
            (await memory.CreatePreKeyBundleAsync()).Ok();
        }

        [Fact]
        public async Task SynchronousMethods_ExplainThatTheStorageIsAsynchronous()
        {
            AsyncTestStorage storage = new();
            SecureMessagingOptions options = Options(storage);
            Assert.Throws<ArgumentException>(() => new SecureMessaging(options));
            Assert.Throws<ArgumentException>(() => new AccountMessaging(options));
            await using SecureMessaging alice = await SecureMessaging.OpenAsync(options);
            CryptoResult<bool> result = alice.CreateIdentity();
            result.Fails(CryptoErrorCode.InvalidArgument);
            Assert.Contains("Async", result.Error);
            Assert.False(alice.HasIdentity);

            options.SessionStorage = new TestStorage();
            await Assert.ThrowsAsync<ArgumentException>(() => SecureMessaging.OpenAsync(options));
            await Assert.ThrowsAsync<ArgumentException>(() => SecureMessaging.OpenAsync(new SecureMessagingOptions { AsyncSessionStorage = storage }));
        }

        [Fact]
        public async Task WrongKeyAndBrokenStorage_FailWhenOpening()
        {
            AsyncTestStorage storage = new();
            await (await SecureMessaging.OpenAsync(Options(storage))).DisposeAsync();
            SecureMessagingOptions options = Options(storage);
            options.StorageKey = [.. Enumerable.Repeat((byte)1, 32)];
            await Assert.ThrowsAsync<InvalidOperationException>(() => SecureMessaging.OpenAsync(options));
            storage.CallsUntilFailure = 0;
            InvalidOperationException error = await Assert.ThrowsAsync<InvalidOperationException>(() => AccountMessaging.OpenAsync(Options(storage)));
            Assert.Contains("The disk is full.", error.Message);
        }

        [Fact]
        public async Task ParallelCalls_RunOneAfterTheOther()
        {
            await using Pair pair = await Pair.Create();
            byte[][] messages = await Task.WhenAll(Enumerable.Range(0, 40).Select(i => Task.Run(async () => (await pair.Alice.SendMessageAsync("bob", $"{i}")).Ok())));
            string[] texts = await Task.WhenAll(messages.Select(message => Task.Run(async () => (await pair.Bob.ReceiveMessageAsync("alice", message)).Ok())));
            Assert.Equal(Enumerable.Range(0, 40).Select(i => $"{i}").OrderBy(text => text), texts.OrderBy(text => text));
        }

        /// <summary>A user interface asks for these things while a message is being stored.</summary>
        [Fact]
        public async Task Reading_DoesNotWaitForTheStorage()
        {
            await using Pair pair = await Pair.Create();
            byte[] toAlice = (await pair.Bob.SendMessageAsync("alice", "x")).Ok();
            pair.AliceStorage.Hold();
            Task<CryptoResult<byte[]>> sending = pair.Alice.SendMessageAsync("bob", "slow");
            Assert.False(sending.IsCompleted);
            Assert.True(pair.Alice.HasIdentity);
            Assert.True(pair.Alice.HasSession("bob"));
            Assert.Equal(["bob"], pair.Alice.ListPeers());
            Assert.Equal(pair.Bob.GetSafetyNumber("alice").Ok(), pair.Alice.GetSafetyNumber("bob").Ok());
            Assert.Equal("bob", pair.Alice.IdentifySender(toAlice).Ok().PeerId);
            pair.Alice.GetSessionInfo("bob").Ok();
            Assert.False(sending.IsCompleted);
            pair.AliceStorage.Release();
            Assert.Equal("slow", (await pair.Bob.ReceiveMessageAsync("alice", (await sending).Ok())).Ok());
        }

        [Fact]
        public async Task Cancellation_OnlyEndsTheWaiting()
        {
            await using Pair pair = await Pair.Create();
            using CancellationTokenSource first = new();
            using CancellationTokenSource second = new();
            pair.AliceStorage.Hold();
            Task<CryptoResult<byte[]>> running = pair.Alice.SendMessageAsync("bob", "running", first.Token);
            Task<CryptoResult<byte[]>> waiting = pair.Alice.SendMessageAsync("bob", "waiting", second.Token);
            first.Cancel();
            second.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
            Assert.False(running.IsCompleted);
            pair.AliceStorage.Release();
            Assert.Equal("running", (await pair.Bob.ReceiveMessageAsync("alice", (await running).Ok())).Ok());
            Assert.Equal("next", (await pair.Bob.ReceiveMessageAsync("alice", (await pair.Alice.SendMessageAsync("bob", "next")).Ok())).Ok());
        }

        /// <summary>When the new state of a session is not stored, its message must not be sent: after a restart the same key would be used again.</summary>
        [Fact]
        public async Task FailingStorage_ChangesNothing()
        {
            await using Pair pair = await Pair.Create();
            for (int calls = 0; ; calls++)
            {
                pair.AliceStorage.CallsUntilFailure = calls;
                CryptoResult<byte[]> sent = await pair.Alice.SendMessageAsync("bob", "x");
                pair.AliceStorage.CallsUntilFailure = int.MaxValue;
                if (sent.IsSuccess)
                {
                    Assert.Equal(3, calls);
                    Assert.Equal("x", (await pair.Bob.ReceiveMessageAsync("alice", sent.Value)).Ok());
                    break;
                }

                sent.Fails(CryptoErrorCode.StorageFailed);
                Assert.Contains("The disk is full.", sent.Error);
            }

            byte[] message = (await pair.Bob.SendMessageAsync("alice", "y")).Ok();
            pair.AliceStorage.CallsUntilFailure = 1;
            (await pair.Alice.ReceiveMessageAsync("bob", message)).Fails(CryptoErrorCode.StorageFailed);
            pair.AliceStorage.CallsUntilFailure = int.MaxValue;
            Assert.Equal("y", (await pair.Alice.ReceiveMessageAsync("bob", message)).Ok());
        }

        [Fact]
        public async Task Callback_StoresTheMessageBeforeItsKeyIsDeleted()
        {
            await using Pair pair = await Pair.Create();
            byte[] message = (await pair.Alice.SendMessageAsync("bob", [1])).Ok();
            byte[] before = pair.BobStorage.Content.Records.Single(record => record.Key.Contains("-peer-", StringComparison.Ordinal)).Value;
            (await pair.Bob.ReceiveDataAsync("alice", message, async _ =>
            {
                await Task.Yield();
                throw new IOException("The database is closed.");
            })).Fails(CryptoErrorCode.General);
            byte[]? stored = null;
            (await pair.Bob.ReceiveDataAsync("alice", message, async data =>
            {
                await Task.Yield();
                Assert.Equal(before, pair.BobStorage.Content.Records.Single(record => record.Key.Contains("-peer-", StringComparison.Ordinal)).Value);
                stored = data;
            })).Ok();
            Assert.Equal([1], stored);
            message = (await pair.Alice.SendMessageAsync("bob", [2])).Ok();
            (await pair.Bob.ReceiveSealedAsync(message, received =>
            {
                stored = received.Data;
                return Task.CompletedTask;
            })).Ok();
            Assert.Equal([2], stored);
            (await pair.Bob.ReceiveDataAsync("alice", message, (Func<byte[], Task>)null!)).Fails(CryptoErrorCode.InvalidArgument);
        }

        [Fact]
        public async Task Callback_CannotUseTheInstanceButNeverHangs()
        {
            await using Pair pair = await Pair.Create();
            byte[] message = (await pair.Alice.SendMessageAsync("bob", [1])).Ok();
            Task<CryptoResult<byte[]>>? later = null;
            TaskCompletionSource ended = new(TaskCreationOptions.RunContinuationsAsynchronously);
            (await pair.Bob.ReceiveDataAsync("alice", message, async _ =>
            {
                (await pair.Bob.SendMessageAsync("alice", "inside")).Fails(CryptoErrorCode.InvalidArgument);
                (await Task.Run(() => pair.Bob.SendMessageAsync("alice", "other thread"))).Fails(CryptoErrorCode.InvalidArgument);
                await Assert.ThrowsAsync<InvalidOperationException>(async () => await pair.Bob.DisposeAsync());
                Assert.True(pair.Bob.HasSession("alice"));

                // This starts here, but runs when the operation is over.
                later = Task.Run(async () =>
                {
                    await ended.Task;
                    return await pair.Bob.SendMessageAsync("alice", "later");
                });
            })).Ok();
            ended.SetResult();
            Assert.Equal("later", (await pair.Alice.ReceiveMessageAsync("bob", (await later!).Ok())).Ok());
        }

        [Fact]
        public async Task Dispose_WaitsForTheRunningOperation()
        {
            Pair pair = await Pair.Create();
            pair.AliceStorage.Hold();
            Task<CryptoResult<byte[]>> running = pair.Alice.SendMessageAsync("bob", "last");
            Task disposing = pair.Alice.DisposeAsync().AsTask();
            Task<CryptoResult<byte[]>> late = pair.Alice.SendMessageAsync("bob", "late");
            Assert.False(disposing.IsCompleted);
            pair.AliceStorage.Release();
            Assert.Equal("last", (await pair.Bob.ReceiveMessageAsync("alice", (await running).Ok())).Ok());
            await disposing;
            await Assert.ThrowsAsync<ObjectDisposedException>(() => late);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => pair.Alice.SendMessageAsync("bob", "x"));
            Assert.Throws<ObjectDisposedException>(() => pair.Alice.GetSafetyNumber("bob"));
            await pair.Alice.DisposeAsync();
            pair.Alice.Dispose();
            await pair.DisposeAsync();
        }

        /// <summary>Applications with a user interface block its thread sometimes. The library must not need this thread to go on.</summary>
        [Fact]
        public async Task Methods_DoNotNeedTheThreadOfTheCaller()
        {
            Assert.SkipWhen(OperatingSystem.IsBrowser(), "A browser has only one thread.");
            await using Pair pair = await Pair.Create();
            Task<string> work = Task.Run(() =>
            {
                SynchronizationContext.SetSynchronizationContext(new BlockedContext());
#pragma warning disable xUnit1031 // Blocking is what this test is about.
                byte[] message = pair.Alice.SendMessageAsync("bob", "x").GetAwaiter().GetResult().Ok();
                return pair.Bob.ReceiveMessageAsync("alice", message).GetAwaiter().GetResult().Ok();
#pragma warning restore xUnit1031
            });
            Assert.Same(work, await Task.WhenAny(work, Task.Delay(TimeSpan.FromSeconds(20))));
            Assert.Equal("x", await work);
        }

        [Fact]
        public async Task Accounts_WorkAsWell()
        {
            AsyncTestStorage phoneStorage = new();
            AsyncTestStorage bobStorage = new();
            AccountMessaging phone = await AccountMessaging.OpenAsync(Options(phoneStorage));
            await using AccountMessaging laptop = await AccountMessaging.OpenAsync(Options(new AsyncTestStorage()));
            await using AccountMessaging bob = await AccountMessaging.OpenAsync(Options(bobStorage));
            (await phone.CreateAccountAsync()).Ok();
            (await bob.CreateAccountAsync()).Ok();
            (await laptop.CompleteLinkAsync((await phone.AddDeviceAsync((await laptop.CreateLinkRequestAsync()).Ok())).Ok())).Ok();
            (await phone.SetDevicesAsync("bob", bob.GetDeviceList().Ok())).Ok();
            (await bob.SetDevicesAsync("alice", phone.GetDeviceList().Ok())).Ok();
            (await phone.InitializeSessionAsync("bob", bob.DeviceId, (await bob.CreatePreKeyPublicationAsync(1)).Ok().TakeBundle())).Ok();
            (await phone.InitializeSessionAsync(null, laptop.DeviceId, (await laptop.CreatePreKeyPublicationAsync(1)).Ok().TakeBundle())).Ok();
            (await phone.VerifySafetyNumberAsync("bob", bob.GetSafetyNumber("alice").Ok())).Ok();
            IReadOnlyList<DeviceMessage> messages = (await phone.SendAsync("bob", "Hi"u8.ToArray())).Ok().Messages;
            Assert.Equal("bob", (await laptop.ReceiveAsync(messages[1].Message)).Ok().SentTo);

            // The application stores the message. The first attempt fails, and nothing is lost.
            (await bob.ReceiveAsync(messages[0].Message, async _ =>
            {
                await Task.Yield();
                throw new IOException("The database is closed.");
            })).Fails(CryptoErrorCode.General);
            string? text = null;
            (await bob.ReceiveAsync(messages[0].Message, async received =>
            {
                await Task.Yield();
                text = Encoding.UTF8.GetString(received.Data);
            })).Ok();
            Assert.Equal("Hi", text);

            await phone.DisposeAsync();
            phone = await AccountMessaging.OpenAsync(Options(phoneStorage));
            Assert.True(phone.CanManageDevices);
            Assert.True(phone.IsVerified("bob"));
            Assert.True((await phone.RemoveDeviceAsync(laptop.DeviceId)).Ok());
            byte[] answer = (await bob.SendAsync("alice", [1])).Ok().Messages.Single().Message;
            Assert.Equal([1], (await phone.ReceiveAsync(answer)).Ok().Data);
            Assert.True((await phone.RemoveContactAsync("bob")).Ok());
            await phone.DisposeAsync();
        }

        [Fact]
        public async Task Accounts_StoreGroupKeysToo()
        {
            await using AccountMessaging alice = await AccountMessaging.OpenAsync(Options(new AsyncTestStorage()));
            await using AccountMessaging bob = await AccountMessaging.OpenAsync(Options(new AsyncTestStorage()));
            (await alice.CreateAccountAsync()).Ok();
            (await bob.CreateAccountAsync()).Ok();
            (await alice.SetDevicesAsync("bob", bob.GetDeviceList().Ok())).Ok();
            (await bob.SetDevicesAsync("alice", alice.GetDeviceList().Ok())).Ok();
            (await alice.InitializeSessionAsync("bob", bob.DeviceId, (await bob.CreatePreKeyPublicationAsync(1)).Ok().TakeBundle())).Ok();
            GroupSessionOptions options = new() { CryptoProvider = TestSetup.DefaultProvider };
            using GroupSession aliceGroup = new("club", alice.LocalAddress, options);
            using GroupSession bobGroup = new("club", bob.LocalAddress, options);
            aliceGroup.Initialize().Ok();
            bobGroup.Initialize().Ok();
            alice.UpdateGroup(aliceGroup, ["bob"]).Ok();
            bob.UpdateGroup(bobGroup, ["alice"]).Ok();
            byte[] key = (await alice.SendGroupKeyAsync(aliceGroup)).Ok().Messages.Single().Message;
            bool couldDecrypt = false;
            byte[] message = aliceGroup.Encrypt([1]).Ok();
            (await bob.ReceiveAsync(
                key,
                received =>
                {
                    Assert.Equal("club", received.GroupId);
                    couldDecrypt = bobGroup.Recognizes(message);
                    return Task.CompletedTask;
                },
                _ => bobGroup)).Ok();
            Assert.True(couldDecrypt);
            Assert.Equal([1], bobGroup.Decrypt(message).Ok().Data);
        }

        /// <summary>The pre-keys belong to the sessions and the contacts to the account, but both are in one storage. The storage checks for overlaps.</summary>
        [Fact]
        public async Task AccountAndSessions_NeverUseTheStorageAtTheSameTime()
        {
            AsyncTestStorage storage = new();
            await using AccountMessaging alice = await AccountMessaging.OpenAsync(Options(storage));
            await using AccountMessaging bob = await AccountMessaging.OpenAsync(Options(new AsyncTestStorage()));
            (await alice.CreateAccountAsync()).Ok();
            (await bob.CreateAccountAsync()).Ok();
            storage.Hold();
            Task<CryptoResult<bool>> contact = alice.SetDevicesAsync("bob", bob.GetDeviceList().Ok());
            Task<CryptoResult<PreKeyPublication>> preKeys = alice.CreatePreKeyPublicationAsync(1);
            await Task.Delay(50);
            storage.Release();
            (await contact).Ok();
            (await preKeys).Ok();
        }

        [Fact]
        public void SynchronousAccounts_CanStoreBeforeTheKeyIsDeleted()
        {
            SecureMessagingOptions options = new() { CryptoProvider = TestSetup.DefaultProvider };
            using AccountMessaging alice = new(options);
            using AccountMessaging bob = new(options);
            alice.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            alice.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            bob.SetDevices("alice", alice.GetDeviceList().Ok()).Ok();
            alice.InitializeSession("bob", bob.DeviceId, bob.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            byte[] message = alice.Send("bob", [1]).Ok().Messages[0].Message;
            bob.Receive(message, (AccountMessage _) => throw new IOException()).Fails(CryptoErrorCode.General);
            byte[]? stored = null;
            bob.Receive(message, received => stored = received.Data).Ok();
            Assert.Equal([1], stored);
            bob.Receive(message, received => stored = received.Data).Fails(CryptoErrorCode.DuplicateMessage);
            bob.Receive(message, (Action<AccountMessage>)null!).Fails(CryptoErrorCode.InvalidArgument);
        }

        private static SecureMessagingOptions Options(
            IAsyncSessionStorage storage,
            CipherSuite suite = CipherSuite.P384MLKem1024,
            string? provider = null)
        {
            return new SecureMessagingOptions
            {
                Suite = suite,
                CryptoProvider = provider == null ? TestSetup.DefaultProvider : TestSetup.Provider(provider),
                Clock = new TestClock().Read,
                AsyncSessionStorage = storage,
                StorageKey = MessagingUser.StorageKey,
            };
        }

        /// <summary>Two users who have exchanged messages.</summary>
        private sealed class Pair : IAsyncDisposable
        {
            private Pair(SecureMessaging alice, AsyncTestStorage aliceStorage, SecureMessaging bob, AsyncTestStorage bobStorage)
            {
                Alice = alice;
                AliceStorage = aliceStorage;
                Bob = bob;
                BobStorage = bobStorage;
            }

            public SecureMessaging Alice { get; }

            public AsyncTestStorage AliceStorage { get; }

            public SecureMessaging Bob { get; }

            public AsyncTestStorage BobStorage { get; }

            public static async Task<Pair> Create()
            {
                AsyncTestStorage aliceStorage = new();
                AsyncTestStorage bobStorage = new();
                Pair pair = new(await SecureMessaging.OpenAsync(Options(aliceStorage)), aliceStorage, await SecureMessaging.OpenAsync(Options(bobStorage)), bobStorage);
                (await pair.Alice.CreateIdentityAsync()).Ok();
                (await pair.Bob.CreateIdentityAsync()).Ok();
                (await pair.Alice.InitializeSessionAsync("bob", (await pair.Bob.CreatePreKeyBundleAsync()).Ok())).Ok();
                (await pair.Bob.ReceiveMessageAsync("alice", (await pair.Alice.SendMessageAsync("bob", "ping")).Ok())).Ok();
                (await pair.Alice.ReceiveMessageAsync("bob", (await pair.Bob.SendMessageAsync("alice", "pong")).Ok())).Ok();
                return pair;
            }

            public async ValueTask DisposeAsync()
            {
                await Alice.DisposeAsync();
                await Bob.DisposeAsync();
            }
        }

        /// <summary>A context whose thread never comes back to the work that is posted to it.</summary>
        private sealed class BlockedContext : SynchronizationContext
        {
            public override void Post(SendOrPostCallback d, object? state)
            {
            }
        }
    }
}
