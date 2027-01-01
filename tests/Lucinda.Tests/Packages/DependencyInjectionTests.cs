// <copyright file="DependencyInjectionTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Providers;
using Lucinda.Tests.Messaging;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Lucinda.Tests.Packages
{
    /// <summary>The registration in a service collection.</summary>
    public class DependencyInjectionTests
    {
        [Fact]
        public async Task AddLucinda_GivesEverybodyTheSameInstance()
        {
            AsyncTestStorage storage = new();
            ServiceProvider services = new ServiceCollection()
                .AddSingleton<IAsyncSessionStorage>(storage)
                .AddLucinda((_, options) =>
                {
                    options.CryptoProvider = TestSetup.DefaultProvider;
                    options.StorageKey = MessagingUser.StorageKey;
                })
                .BuildServiceProvider(new ServiceProviderOptions { ValidateOnBuild = true, ValidateScopes = true });

            // Nothing is opened before somebody needs it.
            Assert.Empty(storage.Content.Records);
            SecureMessaging[] instances = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(async () =>
            {
                using IServiceScope scope = services.CreateScope();
                return await scope.ServiceProvider.GetRequiredService<LucindaInstance<SecureMessaging>>().GetAsync();
            })));
            SecureMessaging messaging = Assert.Single(instances.Distinct());
            (await messaging.CreateIdentityAsync()).Ok();
            Assert.NotEmpty(storage.Content.Records);
            LucindaInstance<SecureMessaging> holder = services.GetRequiredService<LucindaInstance<SecureMessaging>>();
            await services.DisposeAsync();
            await Assert.ThrowsAsync<ObjectDisposedException>(() => messaging.CreatePreKeyBundleAsync());
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await holder.GetAsync());
        }

        [Fact]
        public async Task AddLucindaAccounts_UsesASynchronousStorageToo()
        {
            TestStorage storage = new();
            using ServiceProvider services = new ServiceCollection()
                .AddSingleton<ISessionStorage>(storage)
                .AddLucindaAccounts((_, options) =>
                {
                    options.CryptoProvider = TestSetup.DefaultProvider;
                    options.StorageKey = MessagingUser.StorageKey;
                })
                .BuildServiceProvider();
            AccountMessaging account = await services.GetRequiredService<LucindaInstance<AccountMessaging>>().GetAsync();
            account.CreateAccount().Ok();
            Assert.NotEmpty(storage.Records);
            services.Dispose();
            Assert.Throws<ObjectDisposedException>(() => account.GetDeviceList());
        }

        [Fact]
        public void EndToEndEncryption_HasTheSameSuite()
        {
            using ServiceProvider services = new ServiceCollection()
                .AddLucinda((_, options) =>
                {
                    options.Suite = CipherSuite.X25519MLKem768;
                    options.CryptoProvider = TestSetup.Provider(TestSetup.Managed);
                })
                .BuildServiceProvider();
            EndToEndEncryption encryption = services.GetRequiredService<EndToEndEncryption>();
            Assert.Equal(CipherSuite.X25519MLKem768, encryption.Suite);
            Assert.Same(encryption, services.GetRequiredService<EndToEndEncryption>());
        }

        [Fact]
        public async Task FailedOpening_IsTriedAgain()
        {
            AsyncTestStorage storage = new() { CallsUntilFailure = 0 };
            await using ServiceProvider services = new ServiceCollection()
                .AddLucinda((_, options) =>
                {
                    options.CryptoProvider = TestSetup.DefaultProvider;
                    options.AsyncSessionStorage = storage;
                    options.StorageKey = MessagingUser.StorageKey;
                })
                .BuildServiceProvider();
            LucindaInstance<SecureMessaging> holder = services.GetRequiredService<LucindaInstance<SecureMessaging>>();
            await Assert.ThrowsAsync<InvalidOperationException>(() => holder.GetAsync());
            storage.CallsUntilFailure = int.MaxValue;
            (await (await holder.GetAsync()).CreateIdentityAsync()).Ok();
        }

        [Fact]
        public async Task Dispose_ReachesAnInstanceThatIsStillBeingOpened()
        {
            AsyncTestStorage storage = new();
            storage.Hold();
            ServiceProvider services = new ServiceCollection()
                .AddLucinda((_, options) =>
                {
                    options.CryptoProvider = TestSetup.DefaultProvider;
                    options.AsyncSessionStorage = storage;
                    options.StorageKey = MessagingUser.StorageKey;
                })
                .BuildServiceProvider();
            Task<SecureMessaging> opening = services.GetRequiredService<LucindaInstance<SecureMessaging>>().GetAsync();
            services.Dispose();
            storage.Release();
            SecureMessaging messaging = await opening;
            for (int i = 0; i < 100; i++)
            {
                try
                {
                    messaging.ExportIdentity();
                    await Task.Delay(20);
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
            }

            Assert.Fail("The instance was not disposed.");
        }

        [Fact]
        public void SecondRegistration_IsRejected()
        {
            IServiceCollection services = new ServiceCollection().AddLucinda();
            Assert.Throws<InvalidOperationException>(() => services.AddLucindaAccounts());
            Assert.Throws<InvalidOperationException>(() => services.AddLucinda());
            Assert.Throws<ArgumentNullException>(() => LucindaServiceCollectionExtensions.AddLucinda(null!));
        }
    }
}
