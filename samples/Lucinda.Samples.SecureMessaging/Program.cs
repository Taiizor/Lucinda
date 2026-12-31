// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Protocol.Handshake;
using System.Text;

namespace Lucinda.Samples.SecureMessagingSample
{
    /// <summary>
    /// A conversation between two users, with a server that distributes pre-keys and transports messages.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            using SecureMessaging alice = Create();
            using SecureMessaging bob = Create();

            SampleProvider.Title("Bob publishes pre-keys and goes offline");
            byte[] upload = bob.CreatePreKeyPublication(oneTimePreKeyCount: 10).OrThrow().ToBytes();
            PreKeyPublication onServer = PreKeyPublication.FromBytes(upload).OrThrow();
            Console.WriteLine($"Uploaded {upload.Length / 1024} KB with {onServer.RemainingOneTimePreKeys} one-time pre-keys");

            SampleProvider.Title("Alice starts a session while Bob is offline");
            byte[] download = onServer.TakeBundle().ToBytes();
            alice.InitializeSession("bob", PreKeyBundle.FromBytes(download).OrThrow()).OrThrow();
            byte[] first = alice.SendMessage("bob", "Hi Bob, are you there?").OrThrow();
            byte[] second = alice.SendMessage("bob", "I have news.").OrThrow();
            Console.WriteLine($"The first messages carry the handshake and have {first.Length} bytes");

            SampleProvider.Title("Bob comes back. The messages arrive in the wrong order");
            Console.WriteLine($"Alice: {bob.ReceiveMessage("alice", second).OrThrow()}");
            Console.WriteLine($"Alice: {bob.ReceiveMessage("alice", first).OrThrow()}");
            Console.WriteLine($"Alice, once more: {bob.ReceiveMessage("alice", first).ErrorCode}");

            SampleProvider.Title("The conversation continues with new keys all the time");
            for (int i = 1; i <= 4; i++)
            {
                Console.WriteLine($"Bob:   {alice.ReceiveMessage("bob", bob.SendMessage("alice", $"Answer {i}").OrThrow()).OrThrow()}");
                Console.WriteLine($"Alice: {bob.ReceiveMessage("alice", alice.SendMessage("bob", $"Question {i}").OrThrow()).OrThrow()}");
            }

            SessionInfo info = alice.GetSessionInfo("bob").OrThrow();
            Console.WriteLine($"{info.Suite}, {info.PostQuantumExchanges} post-quantum key exchanges so far");

            SampleProvider.Title("Alice and Bob compare their safety number");
            Console.WriteLine(alice.GetSafetyNumber("bob").OrThrow());
            Console.WriteLine($"Same number on both sides: {alice.VerifySafetyNumber("bob", bob.GetSafetyNumber("alice").OrThrow()).IsSuccess}");
        }

        private static SecureMessaging Create()
        {
            SecureMessaging messaging = new(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
            messaging.CreateIdentity().OrThrow();
            return messaging;
        }
    }
}
