// <copyright file="FormatTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

#pragma warning disable xUnit1051 // These tests also run without the runner that has a cancellation token.
using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using System.Text;
using Xunit;

namespace Lucinda.Tests.Messaging
{
    /// <summary>
    /// Everything that an earlier version has stored or sent still works. The files in Formats contain sessions, messages and keys of version 2.0, one file
    /// per suite. They must never change: when one of these tests fails, users of 2.0 would lose their sessions.
    /// </summary>
    /// <remarks>To add a file for a new format, set LUCINDA_FORMATS to a directory and run <see cref="NewFile_WorksToo"/>.</remarks>
    public class FormatTests
    {
        private const string Version = "2.0";
        private const string Password = "correct horse battery staple";
        private static readonly byte[] Data = [1, 2, 3, 4];

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Sessions_GoOn(CipherSuite suite, string provider)
        {
            CheckSessions(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Groups_GoOn(CipherSuite suite, string provider)
        {
            CheckGroup(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void Accounts_GoOn(CipherSuite suite, string provider)
        {
            CheckAccounts(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public void EncryptedAndSignedData_StaysReadable(CipherSuite suite, string provider)
        {
            CheckData(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public async Task StreamsAndBackups_StayReadable(CipherSuite suite, string provider)
        {
            await CheckStreams(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
            CheckBackups(FormatFile.Load(suite), suite, TestSetup.Provider(provider));
        }

        [Theory]
        [MemberData(nameof(TestSetup.Suites), MemberType = typeof(TestSetup))]
        public async Task NewFile_WorksToo(CipherSuite suite, string provider)
        {
            ICryptoProvider cryptoProvider = TestSetup.Provider(provider);
            FormatFile file = new();
            WriteSessions(file, suite, cryptoProvider);
            WriteGroup(file, suite, cryptoProvider);
            WriteAccounts(file, suite, cryptoProvider);
            WriteData(file, suite, cryptoProvider);
            await WriteStreams(file, suite, cryptoProvider);
            WriteBackups(file, suite, cryptoProvider);
            if (Environment.GetEnvironmentVariable("LUCINDA_FORMATS") is { Length: > 0 } directory)
            {
                File.WriteAllText(Path.Combine(directory, $"{Version}-{suite}.txt"), file.ToString());
            }

            file = FormatFile.Parse(file.ToString());
            CheckSessions(file, suite, cryptoProvider);
            CheckGroup(file, suite, cryptoProvider);
            CheckAccounts(file, suite, cryptoProvider);
            CheckData(file, suite, cryptoProvider);
            await CheckStreams(file, suite, cryptoProvider);
            CheckBackups(file, suite, cryptoProvider);
        }

        /// <summary>Alice has written her first message, and later the two are in the middle of a key exchange.</summary>
        private static void WriteSessions(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            TestStorage aliceStorage = new();
            TestStorage bobStorage = new();
            using SecureMessaging alice = Open(aliceStorage, suite, provider);
            using SecureMessaging bob = Open(bobStorage, suite, provider);
            alice.CreateIdentity().Ok();
            bob.CreateIdentity().Ok();
            PreKeyPublication publication = bob.CreatePreKeyPublication(2).Ok();
            file.Add("first/publication", publication.ToBytes());
            alice.InitializeSession("bob", publication.TakeBundle()).Ok();
            byte[] message = alice.SendMessage("bob", "first").Ok();
            file.Add("first/alice", aliceStorage);
            file.Add("first/bob", bobStorage);
            file.Add("first/message", message);
            bob.ReceiveMessage("alice", message).Ok();

            // After 20 round trips Bob has the new key of the post-quantum ratchet, and Alice does not have it yet.
            for (int i = 0; i < 20; i++)
            {
                alice.ReceiveMessage("bob", bob.SendMessage("alice", $"to Alice {i}").Ok()).Ok();
                bob.ReceiveMessage("alice", alice.SendMessage("bob", $"to Bob {i}").Ok()).Ok();
            }

            byte[] toAlice = bob.SendMessage("alice", "late").Ok();
            byte[] toBob = alice.SendMessage("bob", "late").Ok();
            file.Add("later/alice", aliceStorage);
            file.Add("later/bob", bobStorage);
            file.Add("later/to-alice", toAlice);
            file.Add("later/to-bob", toBob);
        }

        private static void CheckSessions(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            PreKeyPublication publication = PreKeyPublication.FromBytes(file["first/publication"]).Ok();
            using (SecureMessaging alice = Open(file.Storage("first/alice"), suite, provider))
            using (SecureMessaging bob = Open(file.Storage("first/bob"), suite, provider))
            {
                Assert.Equal("first", bob.ReceiveMessage("alice", file["first/message"]).Ok());
                Talk(alice, bob, 2);

                // Alice has used the first bundle. A new user verifies the signatures of the next one, and writes to Bob.
                publication.TakeBundle();
                using SecureMessaging carol = Open(new TestStorage(), suite, provider);
                carol.CreateIdentity().Ok();
                carol.InitializeSession("bob", publication.TakeBundle()).Ok();
                Assert.Equal("hello", bob.ReceiveMessage("carol", carol.SendMessage("bob", "hello").Ok()).Ok());
            }

            using (SecureMessaging alice = Open(file.Storage("later/alice"), suite, provider))
            using (SecureMessaging bob = Open(file.Storage("later/bob"), suite, provider))
            {
                // The rest of the exchange, and one more in the other direction
                Talk(alice, bob, 40);
                Assert.Equal("late", alice.ReceiveMessage("bob", file["later/to-alice"]).Ok());
                Assert.Equal("late", bob.ReceiveMessage("alice", file["later/to-bob"]).Ok());
            }
        }

        private static void Talk(SecureMessaging alice, SecureMessaging bob, int roundTrips)
        {
            for (int i = 0; i < roundTrips; i++)
            {
                Assert.Equal($"{i}", alice.ReceiveMessage("bob", bob.SendMessage("alice", $"{i}").Ok()).Ok());
                Assert.Equal($"{i}", bob.ReceiveMessage("alice", alice.SendMessage("bob", $"{i}").Ok()).Ok());
            }
        }

        private static void WriteGroup(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            GroupSessionOptions options = new() { Suite = suite, CryptoProvider = provider, Clock = new TestClock().Read };
            using GroupSession alice = new("club", "alice", options);
            using GroupSession bob = new("club", "bob", options);
            alice.Initialize().Ok();
            bob.Initialize().Ok();
            alice.AddParticipant("bob").Ok();
            bob.AddParticipant("alice").Ok();
            byte[] distribution = alice.CreateDistributionMessage().Ok();
            file.Add("group/distribution", distribution);
            file.Add("group/new-member", bob.ExportState(MessagingUser.StorageKey).Ok());
            bob.ProcessDistributionMessage("alice", distribution).Ok();
            byte[] message = alice.Encrypt(Data).Ok();
            file.Add("group/alice", alice.ExportState(MessagingUser.StorageKey).Ok());
            file.Add("group/bob", bob.ExportState(MessagingUser.StorageKey).Ok());
            file.Add("group/message", message);
        }

        private static void CheckGroup(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            GroupSessionOptions options = new() { Suite = suite, CryptoProvider = provider, Clock = new TestClock().Read };
            using GroupSession alice = GroupSession.ImportState(file["group/alice"], MessagingUser.StorageKey, options).Ok();
            using GroupSession bob = GroupSession.ImportState(file["group/bob"], MessagingUser.StorageKey, options).Ok();
            using GroupSession newMember = GroupSession.ImportState(file["group/new-member"], MessagingUser.StorageKey, options).Ok();
            newMember.ProcessDistributionMessage("alice", file["group/distribution"]).Ok();
            byte[] next = alice.Encrypt([5]).Ok();
            foreach (GroupSession member in new[] { bob, newMember })
            {
                ReceivedGroupMessage message = member.Decrypt(file["group/message"]).Ok();
                Assert.Equal("alice", message.SenderId);
                Assert.Equal(Data, message.Data);
                Assert.Equal([5], member.Decrypt(next).Ok().Data);
            }
        }

        private static void WriteAccounts(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            TestStorage phoneStorage = new();
            TestStorage laptopStorage = new();
            TestStorage bobStorage = new();
            using AccountMessaging phone = OpenAccount(phoneStorage, suite, provider);
            using AccountMessaging laptop = OpenAccount(laptopStorage, suite, provider);
            using AccountMessaging bob = OpenAccount(bobStorage, suite, provider);
            phone.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            phone.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            byte[] request = laptop.CreateLinkRequest().Ok();
            file.Add("account/request", request);
            file.Add("account/secret", laptop.LinkSecret!);
            file.Add("account/new-laptop", laptopStorage);
            byte[] response = phone.AddDevice(request).Ok();
            file.Add("account/response", response);
            laptop.CompleteLink(response).Ok();

            SenderCertificateIssuer issuer = new(suite, provider) { Clock = new TestClock().Read };
            using AsymmetricKeyPair key = issuer.GenerateKeyPair().Ok();
            phone.SenderCertificate = issuer.Issue("alice", phone.GetDeviceList().Ok(), key.PrivateKey, TimeSpan.FromDays(1)).Ok();
            file.Add("account/issuer", key.PublicKey);
            phone.InitializeSession("bob", 1, bob.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            phone.InitializeSession(null, 2, laptop.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            IReadOnlyList<DeviceMessage> messages = phone.Send("bob", Data).Ok().Messages;
            file.Add("account/phone", phoneStorage);
            file.Add("account/laptop", laptopStorage);
            file.Add("account/bob", bobStorage);
            file.Add("account/message", messages.Single(message => message.Recipient.Contact == "bob").Message);
            file.Add("account/copy", messages.Single(message => message.Recipient.Contact == null).Message);
        }

        private static void CheckAccounts(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            using (AccountMessaging newLaptop = OpenAccount(file.Storage("account/new-laptop"), suite, provider))
            {
                Assert.Equal(file["account/secret"], file["account/request"][^32..]);
                newLaptop.LinkSecret = file["account/secret"];
                newLaptop.CompleteLink(file["account/response"]).Ok();
                Assert.Equal(2u, newLaptop.DeviceId);
                Assert.Equal(["bob"], newLaptop.ListContacts());
            }

            using AccountMessaging phone = OpenAccount(file.Storage("account/phone"), suite, provider);
            using AccountMessaging laptop = OpenAccount(file.Storage("account/laptop"), suite, provider);
            using AccountMessaging bob = OpenAccount(file.Storage("account/bob"), suite, provider, file["account/issuer"]);
            Assert.Equal(phone.GetSafetyNumber("bob").Ok(), laptop.GetSafetyNumber("bob").Ok());
            AccountMessage message = bob.Receive(file["account/message"]).Ok();
            Assert.Equal(new AccountDevice("alice", 1), message.Sender);
            Assert.Equal(Data, message.Data);
            AccountMessage copy = laptop.Receive(file["account/copy"]).Ok();
            Assert.Equal(new AccountDevice(null, 1), copy.Sender);
            Assert.Equal("bob", copy.SentTo);
            Assert.Equal(Data, copy.Data);
            byte[] answer = bob.Send("alice", [6]).Ok().Messages.Single(sent => sent.Recipient.DeviceId == 1).Message;
            Assert.Equal([6], phone.Receive(answer).Ok().Data);
            Assert.Equal(phone.GetSafetyNumber("bob").Ok(), bob.GetSafetyNumber("alice").Ok());
            Assert.True(phone.RemoveDevice(2).Ok());
        }

        private static void WriteData(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            EndToEndEncryption encryption = OpenEncryption(suite, provider);
            using AsymmetricKeyPair recipient = encryption.GenerateKeyPair().Ok();
            using AsymmetricKeyPair sender = encryption.GenerateSigningKeyPair().Ok();
            file.Add("data/recipient", recipient.PrivateKey);
            file.Add("data/recipient-public", recipient.PublicKey);
            file.Add("data/sender", sender.PrivateKey);
            file.Add("data/sender-public", sender.PublicKey);
            file.Add("data/encrypted", encryption.EncryptData(Data, recipient.PublicKey, [7]).Ok());
            file.Add("data/signature", encryption.SignData(Data, sender.PrivateKey).Ok());
            file.Add("data/encrypted-and-signed", encryption.EncryptAndSign(Data, recipient.PublicKey, sender.PrivateKey, [7]).Ok());
        }

        private static void CheckData(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            EndToEndEncryption encryption = OpenEncryption(suite, provider);
            Assert.Equal(Data, encryption.DecryptData(file["data/encrypted"], file["data/recipient"], [7]).Ok());
            Assert.True(encryption.VerifySignature(Data, file["data/signature"], file["data/sender-public"]).Ok());
            Assert.Equal(Data, encryption.DecryptAndVerify(file["data/encrypted-and-signed"], file["data/recipient"], file["data/sender-public"], [7]).Ok());

            // The old keys can encrypt and sign as well.
            byte[] encrypted = encryption.EncryptAndSign([8], file["data/recipient-public"], file["data/sender"]).Ok();
            Assert.Equal([8], encryption.DecryptAndVerify(encrypted, file["data/recipient"], file["data/sender-public"]).Ok());
        }

        private static async Task WriteStreams(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            byte[] key = StreamEncryption.GenerateKey();
            using MemoryStream symmetric = new();
            (await new StreamEncryption(provider).EncryptAsync(new MemoryStream(new byte[70_000]), symmetric, key, [7])).Ok();
            file.Add("stream/key", key);
            file.Add("stream/symmetric", symmetric.ToArray());

            EndToEndEncryption encryption = OpenEncryption(suite, provider);
            using AsymmetricKeyPair recipient = encryption.GenerateKeyPair().Ok();
            using MemoryStream sealedStream = new();
            (await encryption.EncryptStreamAsync(new MemoryStream(Data), sealedStream, recipient.PublicKey, [7])).Ok();
            file.Add("stream/recipient", recipient.PrivateKey);
            file.Add("stream/for-recipient", sealedStream.ToArray());
        }

        private static async Task CheckStreams(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            using MemoryStream output = new();
            (await new StreamEncryption(provider).DecryptAsync(new MemoryStream(file["stream/symmetric"]), output, file["stream/key"], [7])).Ok();
            Assert.Equal(new byte[70_000], output.ToArray());
            using MemoryStream forRecipient = new();
            (await OpenEncryption(suite, provider).DecryptStreamAsync(new MemoryStream(file["stream/for-recipient"]), forRecipient, file["stream/recipient"], [7])).Ok();
            Assert.Equal(Data, forRecipient.ToArray());
        }

        private static void WriteBackups(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            using AccountMessaging alice = OpenAccount(new TestStorage(), suite, provider);
            using AccountMessaging bob = OpenAccount(new TestStorage(), suite, provider);
            alice.CreateAccount().Ok();
            bob.CreateAccount().Ok();
            alice.SetDevices("bob", bob.GetDeviceList().Ok()).Ok();
            alice.VerifySafetyNumber("bob", alice.GetSafetyNumber("bob").Ok()).Ok();
            using RecoveryKey key = RecoveryKey.Generate();
            file.Add("backup/key", Encoding.UTF8.GetBytes(key.ToText()));
            file.Add("backup/data", alice.CreateBackup(key, Data).Ok());
            file.Add("backup/safety-number", Encoding.UTF8.GetBytes(alice.GetSafetyNumber("bob").Ok()));

            // One file with a password is enough. It takes half a minute in a browser.
            if (suite == CipherSuite.ClassicalP384 && Environment.GetEnvironmentVariable("LUCINDA_FORMATS") is { Length: > 0 })
            {
                file.Add("backup/with-password", alice.CreateBackup(Password, Data).Ok());
            }
        }

        private static void CheckBackups(FormatFile file, CipherSuite suite, ICryptoProvider provider)
        {
            using RecoveryKey key = RecoveryKey.Parse(Encoding.UTF8.GetString(file["backup/key"])).Ok();
            using AccountMessaging alice = OpenAccount(new TestStorage(), suite, provider);
            Assert.Equal(Data, alice.RestoreBackup(file["backup/data"], key, null).Ok().ApplicationData);
            Assert.True(alice.IsVerified("bob"));
            Assert.Equal(Encoding.UTF8.GetString(file["backup/safety-number"]), alice.GetSafetyNumber("bob").Ok());
            if (file.Contains("backup/with-password"))
            {
                using AccountMessaging other = OpenAccount(new TestStorage(), suite, provider);
                other.RestoreBackup(file["backup/with-password"], Password, null).Ok();
            }
        }

        private static SecureMessagingOptions Options(TestStorage storage, CipherSuite suite, ICryptoProvider provider)
        {
            return new SecureMessagingOptions
            {
                Suite = suite,
                CryptoProvider = provider,
                Clock = new TestClock().Read,
                SessionStorage = storage,
                StorageKey = MessagingUser.StorageKey,
            };
        }

        private static SecureMessaging Open(TestStorage storage, CipherSuite suite, ICryptoProvider provider)
        {
            return new SecureMessaging(Options(storage, suite, provider));
        }

        private static AccountMessaging OpenAccount(TestStorage storage, CipherSuite suite, ICryptoProvider provider, byte[]? issuer = null)
        {
            SecureMessagingOptions options = Options(storage, suite, provider);
            options.SenderCertificateKeys = issuer == null ? [] : [issuer];
            return new AccountMessaging(options);
        }

        private static EndToEndEncryption OpenEncryption(CipherSuite suite, ICryptoProvider provider)
        {
            return new EndToEndEncryption(new EndToEndEncryptionOptions { Suite = suite, CryptoProvider = provider });
        }

        /// <summary>Named values, one per line. The name of a record in a storage follows after a colon.</summary>
        private sealed class FormatFile
        {
            private readonly SortedDictionary<string, byte[]> _values = new(StringComparer.Ordinal);

            public byte[] this[string name] => [.. _values[name]];

            public bool Contains(string name)
            {
                return _values.ContainsKey(name);
            }

            public static FormatFile Load(CipherSuite suite)
            {
                using Stream stream = typeof(FormatFile).Assembly.GetManifestResourceStream($"Formats/{Version}-{suite}")
                    ?? throw new InvalidOperationException($"There is no file for {suite}.");
                using StreamReader reader = new(stream, Encoding.UTF8);
                return Parse(reader.ReadToEnd());
            }

            public static FormatFile Parse(string text)
            {
                FormatFile file = new();
                foreach (string line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    int space = line.LastIndexOf(' ');
                    file.Add(line[..space], Convert.FromBase64String(line[(space + 1)..]));
                }

                return file;
            }

            public void Add(string name, byte[] value)
            {
                _values.Add(name, [.. value]);
            }

            public void Add(string name, TestStorage storage)
            {
                foreach (KeyValuePair<string, byte[]> record in storage.Records)
                {
                    Add($"{name}:{record.Key}", record.Value);
                }
            }

            public TestStorage Storage(string name)
            {
                TestStorage storage = new();
                foreach (KeyValuePair<string, byte[]> value in _values.Where(value => value.Key.StartsWith(name + ":", StringComparison.Ordinal)))
                {
                    storage.Records[value.Key[(name.Length + 1)..]] = [.. value.Value];
                }

                Assert.NotEmpty(storage.Records);
                return storage;
            }

            public override string ToString()
            {
                return string.Concat(_values.Select(value => $"{value.Key} {Convert.ToBase64String(value.Value)}\n"));
            }
        }
    }
}
