// <copyright file="MessagingUser.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Providers;

namespace Lucinda.Tests.Messaging
{
    /// <summary>A user with an identity, a storage and a clock.</summary>
    internal sealed class MessagingUser : IDisposable
    {
        private static readonly byte[] StorageKey = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        private readonly Action<SecureMessagingOptions>? _configure;
        private readonly CipherSuite _suite;
        private readonly ICryptoProvider _provider;
        private readonly TestClock _clock;

        public MessagingUser(
            CipherSuite suite = CipherSuite.P384MLKem1024,
            string? provider = null,
            TestClock? clock = null,
            Action<SecureMessagingOptions>? configure = null,
            TestStorage? storage = null)
        {
            _suite = suite;
            _provider = provider == null ? TestSetup.DefaultProvider : TestSetup.Provider(provider);
            _clock = clock ?? new TestClock();
            _configure = configure;
            Storage = storage ?? new TestStorage();
            Messaging = Open(Storage);
            if (!Messaging.HasIdentity)
            {
                Messaging.CreateIdentity().Ok();
            }
        }

        public SecureMessaging Messaging { get; private set; }

        public TestStorage Storage { get; }

        /// <summary>Loads another instance from a copy of the storage, as somebody who stole it could.</summary>
        public SecureMessaging Steal()
        {
            return Open(Storage.Copy());
        }

        /// <summary>Restarts the application.</summary>
        public void Restart()
        {
            Messaging.Dispose();
            Messaging = Open(Storage);
        }

        public void Dispose()
        {
            Messaging.Dispose();
        }

        /// <summary>Lets this user start a session with another one, and delivers one message in each direction.</summary>
        public void Connect(string ownName, MessagingUser other, string otherName)
        {
            Messaging.InitializeSession(otherName, other.Messaging.CreatePreKeyBundle().Ok()).Ok();
            other.Messaging.ReceiveMessage(ownName, Messaging.SendMessage(otherName, "ping").Ok()).Ok();
            Messaging.ReceiveMessage(otherName, other.Messaging.SendMessage(ownName, "pong").Ok()).Ok();
        }

        private SecureMessaging Open(TestStorage storage)
        {
            SecureMessagingOptions options = new()
            {
                Suite = _suite,
                CryptoProvider = _provider,
                Clock = _clock.Read,
                SessionStorage = storage,
                StorageKey = StorageKey,
            };
            _configure?.Invoke(options);
            return new SecureMessaging(options);
        }
    }
}
