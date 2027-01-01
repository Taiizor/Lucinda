// <copyright file="ParserTests.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Asymmetric;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Tests.Messaging;
using Xunit;

namespace Lucinda.Tests
{
    /// <summary>
    /// Feeds random and damaged data to everything that reads bytes from outside. Nothing may throw, and lengths in the data may not
    /// lead to large allocations.
    /// </summary>
    public class ParserTests
    {
        private const int Rounds = 1000;

        [Fact]
        public void DamagedInput_NeverThrowsOrAllocatesMuch()
        {
            using MessagingUser alice = new();
            using MessagingUser bob = new();
            alice.Messaging.InitializeSession("bob", bob.Messaging.CreatePreKeyBundle().Ok()).Ok();
            byte[] first = alice.Messaging.SendMessage("bob", "x").Ok();
            GroupSessionOptions options = new() { CryptoProvider = TestSetup.DefaultProvider };
            using GroupSession aliceGroup = new("group", "alice", options);
            using GroupSession bobGroup = new("group", "bob", options);
            aliceGroup.Initialize().Ok();
            bobGroup.AddParticipant("alice").Ok();
            byte[] distribution = aliceGroup.CreateDistributionMessage().Ok();
            bobGroup.ProcessDistributionMessage("alice", distribution).Ok();
            byte[] groupMessage = aliceGroup.Encrypt([1]).Ok();
            EndToEndEncryption e2ee = new(new EndToEndEncryptionOptions { CryptoProvider = TestSetup.DefaultProvider });
            using AsymmetricKeyPair keys = e2ee.GenerateKeyPair().Ok();
            byte[] box = e2ee.EncryptData([1], keys.PublicKey).Ok();
            using RsaEncryption? rsa = OperatingSystem.IsBrowser() ? null : new(2048);
            byte[] rsaKey = rsa?.ExportPublicKey(KeyFormat.RsaParameters).Ok() ?? new byte[10];
            byte[] hybrid = new HybridEncryptedData([1, 2], [3, 4]).ToBytes();
            byte[] publication = bob.Messaging.CreatePreKeyPublication(1).Ok().ToBytes();

            SecureMessagingOptions accountOptions = new() { CryptoProvider = TestSetup.DefaultProvider };
            using AccountMessaging phone = new(accountOptions);
            using AccountMessaging laptop = new(accountOptions);
            using AccountMessaging newDevice = new(accountOptions);
            phone.CreateAccount().Ok();
            laptop.CompleteLink(phone.AddDevice(laptop.CreateLinkRequest().Ok()).Ok()).Ok();
            byte[] request = newDevice.CreateLinkRequest().Ok();
            byte[] response = phone.AddDevice(request).Ok();
            byte[] list = phone.GetDeviceList().Ok().ToBytes();
            phone.InitializeSession(null, laptop.DeviceId, laptop.CreatePreKeyPublication(1).Ok().TakeBundle()).Ok();
            byte[] copy = phone.Send(null, [1]).Ok().Messages[0].Message;
            using RecoveryKey recoveryKey = RecoveryKey.Generate();
            byte[] backup = phone.CreateBackup(recoveryKey, [1]).Ok();
            StreamEncryption streams = new(TestSetup.DefaultProvider);
            byte[] stream = Run((input, output) => streams.EncryptAsync(input, output, recoveryKey.ToBytes()), [1, 2, 3]).Output;
            byte[] sealedStream = Run((input, output) => e2ee.EncryptStreamAsync(input, output, keys.PublicKey), [1, 2, 3]).Output;
            SenderCertificateIssuer issuer = new(provider: TestSetup.DefaultProvider);
            using AsymmetricKeyPair server = issuer.GenerateKeyPair().Ok();
            byte[] certificate = issuer.Issue("alice", phone.GetDeviceList().Ok(), server.PrivateKey, TimeSpan.FromDays(1)).Ok().ToBytes();

            (byte[] Valid, Func<byte[], bool> Parse)[] targets =
            [
                (publication, data => PreKeyPublication.FromBytes(data).IsSuccess),
                (bob.Messaging.CreatePreKeyBundle().Ok().ToBytes(), data => PreKeyBundle.FromBytes(data).IsSuccess),
                (first, data => bob.Messaging.ReceiveMessage("alice", data).IsSuccess),
                (groupMessage, data => bobGroup.Decrypt(data).IsSuccess),
                (distribution, data => bobGroup.ProcessDistributionMessage("alice", data).IsSuccess),
                (box, data => e2ee.DecryptData(data, keys.PrivateKey).IsSuccess),
                (keys.PublicKey, data => e2ee.EncryptData([1], data).IsSuccess),
                (keys.PrivateKey, data => e2ee.DecryptData(box, data).IsSuccess),
                (alice.Messaging.ExportIdentity().Ok(), data => alice.Messaging.ImportIdentity(data).IsSuccess),
                (rsaKey, data => rsa?.ImportPublicKey(data, KeyFormat.RsaParameters).IsSuccess == true),
                (hybrid, data => HybridEncryptedData.FromBytes(data).IsSuccess),
                (first, data => bob.Messaging.ReceiveSealed(data).IsSuccess),
                (first, data => bob.Messaging.IdentifySender(data).IsSuccess),
                (groupMessage, bobGroup.Recognizes),
                (list, data => DeviceList.FromBytes(data) is { IsSuccess: true } parsed && phone.SetDevices("x", parsed.Value).IsSuccess),
                (request, data => phone.AddDevice(data).IsSuccess),
                (response, data => newDevice.CompleteLink(data).IsSuccess),
                (certificate, data => SenderCertificate.FromBytes(data).IsSuccess),
                (copy, data => laptop.Receive(data).IsSuccess),
                (copy, data => laptop.IdentifySender(data).IsSuccess),
                (backup, data => newDevice.RestoreBackup(data, recoveryKey, null).IsSuccess),
                (stream, data => Run((input, output) => streams.DecryptAsync(input, output, recoveryKey.ToBytes()), data).Success),
                (sealedStream, data => Run((input, output) => e2ee.DecryptStreamAsync(input, output, keys.PrivateKey), data).Success),
            ];

            Random random = new(1);
            foreach ((byte[] valid, Func<byte[], bool> parse) in targets)
            {
                for (int round = 0; round < Rounds / targets.Length; round++)
                {
                    byte[] data = [.. valid];
                    switch (round % 4)
                    {
                        case 0:
                            data = data[..random.Next(data.Length)];
                            break;
                        case 1:
                            // Large numbers at places where lengths and counts are.
                            data.AsSpan(random.Next(Math.Min(data.Length - 4, 200)), 4).Fill((byte)(random.Next(2) == 0 ? 0xFF : 0x7F));
                            break;
                        case 2:
                            random.NextBytes(data.AsSpan(random.Next(data.Length)));
                            break;
                        default:
                            data = new byte[random.Next(300)];
                            random.NextBytes(data);
                            break;
                    }

                    long before = GC.GetAllocatedBytesForCurrentThread();
                    parse(data);
                    long allocated = GC.GetAllocatedBytesForCurrentThread() - before;
                    Assert.True(allocated < 50_000_000, $"{allocated} bytes were allocated for {data.Length} bytes of input.");
                }
            }
        }

        /// <summary>Runs an operation with streams in memory, which complete at once.</summary>
        private static (bool Success, byte[] Output) Run(Func<Stream, Stream, Task<CryptoResult<long>>> action, byte[] data)
        {
            using MemoryStream output = new();
            Task<CryptoResult<long>> task = action(new MemoryStream(data), output);
            Assert.True(task.IsCompleted);
            return (task.Result.IsSuccess, output.ToArray());
        }
    }
}
