// <copyright file="LucindaServiceCollectionExtensions.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda;
using Lucinda.Abstractions;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection
{
    /// <summary>
    /// Registers the classes of Lucinda.
    /// </summary>
    /// <remarks>
    /// The registered instances belong to one user. That fits applications on the device of the user, such as .NET MAUI or Blazor WebAssembly. A server has no
    /// business with the keys of its users. It can use <see cref="EndToEndEncryption"/> and <see cref="SenderCertificateIssuer"/> for keys of its own.
    /// </remarks>
    public static class LucindaServiceCollectionExtensions
    {
        /// <summary>
        /// Registers <see cref="LucindaInstance{T}"/> of <see cref="SecureMessaging"/>, and <see cref="EndToEndEncryption"/> with the same suite and provider. When
        /// the options have no storage, a registered <see cref="IAsyncSessionStorage"/> or <see cref="ISessionStorage"/> is used.
        /// </summary>
        /// <param name="services">The services.</param>
        /// <param name="configure">Sets the options, for example the storage key. It can use other services.</param>
        /// <returns>The same services.</returns>
        /// <exception cref="InvalidOperationException">Lucinda is registered already.</exception>
        public static IServiceCollection AddLucinda(this IServiceCollection services, Action<IServiceProvider, SecureMessagingOptions>? configure = null)
        {
            return Add(services, configure, SecureMessaging.OpenAsync);
        }

        /// <summary>
        /// Registers <see cref="LucindaInstance{T}"/> of <see cref="AccountMessaging"/>, for users with several devices, instead of the one that
        /// <see cref="AddLucinda"/> registers.
        /// </summary>
        /// <param name="services">The services.</param>
        /// <param name="configure">Sets the options, for example the storage key. It can use other services.</param>
        /// <returns>The same services.</returns>
        /// <exception cref="InvalidOperationException">Lucinda is registered already.</exception>
        public static IServiceCollection AddLucindaAccounts(this IServiceCollection services, Action<IServiceProvider, SecureMessagingOptions>? configure = null)
        {
            return Add(services, configure, AccountMessaging.OpenAsync);
        }

        private static IServiceCollection Add<T>(
            IServiceCollection services,
            Action<IServiceProvider, SecureMessagingOptions>? configure,
            Func<SecureMessagingOptions, Task<T>> open)
            where T : class, IDisposable, IAsyncDisposable
        {
            ArgumentNullException.ThrowIfNull(services);
            if (services.Any(service => service.ServiceType == typeof(LucindaInstance<SecureMessaging>) || service.ServiceType == typeof(LucindaInstance<AccountMessaging>)))
            {
                // Two instances would take the storage from each other.
                throw new InvalidOperationException("Lucinda is registered already. Use either AddLucinda or AddLucindaAccounts.");
            }

            services.AddSingleton(provider => new LucindaInstance<T>(() => open(CreateOptions(provider, configure))));
            services.TryAddSingleton(provider =>
            {
                SecureMessagingOptions options = CreateOptions(provider, configure);
                return new EndToEndEncryption(new EndToEndEncryptionOptions { Suite = options.Suite, CryptoProvider = options.CryptoProvider });
            });
            return services;
        }

        private static SecureMessagingOptions CreateOptions(IServiceProvider provider, Action<IServiceProvider, SecureMessagingOptions>? configure)
        {
            SecureMessagingOptions options = new();
            configure?.Invoke(provider, options);
            if (options.SessionStorage == null && options.AsyncSessionStorage == null)
            {
                options.AsyncSessionStorage = provider.GetService<IAsyncSessionStorage>();
                options.SessionStorage = options.AsyncSessionStorage == null ? provider.GetService<ISessionStorage>() : null;
            }

            return options;
        }
    }
}
