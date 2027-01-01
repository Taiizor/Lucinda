// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Samples.SealedSender
{
    /// <summary>
    /// The server delivers messages without knowing who sent them. It certifies the names of its users in advance, and accepts anonymous
    /// messages only from those who know the token of the recipient.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            Server server = new();
            using SecureMessaging alice = SignIn(server, "alice");
            using SecureMessaging bob = SignIn(server, "bob");
            byte[] tokenOfBob = RandomNumberGenerator.GetBytes(16);
            server.SetTokenHash("bob", SHA256.HashData(tokenOfBob));

            SampleProvider.Title("Alice writes to Bob for the first time. She has got his token from him");
            alice.InitializeSession("bob", bob.CreatePreKeyBundle().OrThrow()).OrThrow();
            byte[] first = alice.SendMessage("bob", "Hello Bob, this is Alice").OrThrow();
            Console.WriteLine($"The server accepts the message: {server.Deliver("bob", tokenOfBob, first)}");
            Console.WriteLine($"The server accepts spam: {server.Deliver("bob", RandomNumberGenerator.GetBytes(16), first)}");
            Console.WriteLine($"The message contains the name of Alice: {first.AsSpan().IndexOf("alice"u8) >= 0}");

            SampleProvider.Title("Bob finds out who it was");
            SealedMessage received = bob.ReceiveSealed(server.Fetch("bob")).OrThrow();
            Console.WriteLine($"{received.PeerId}: {Encoding.UTF8.GetString(received.Data)}");

            SampleProvider.Title("Later messages look like random data, and are recognized all the same");
            byte[] answer = bob.SendMessage("alice", "Hi Alice").OrThrow();
            received = alice.ReceiveSealed(answer).OrThrow();
            Console.WriteLine($"{received.PeerId}: {Encoding.UTF8.GetString(received.Data)}");
            Console.WriteLine($"{answer.Length} bytes, as every short message");
        }

        private static SecureMessaging SignIn(Server server, string name)
        {
            SecureMessaging messaging = new(new SecureMessagingOptions
            {
                CryptoProvider = SampleProvider.Current,
                SenderCertificateKeys = [server.PublicKey],
            });
            messaging.CreateIdentity().OrThrow();
            messaging.SenderCertificate = server.Certify(name, messaging.CreatePreKeyPublication().OrThrow(), messaging.ClaimName(name).OrThrow());
            return messaging;
        }

        private sealed class Server
        {
            private readonly SenderCertificateIssuer _issuer = new(provider: SampleProvider.Current);
            private readonly AsymmetricKeyPair _key;
            private readonly Dictionary<string, byte[]> _tokenHashes = [];
            private readonly Dictionary<string, Queue<byte[]>> _mailboxes = [];

            public Server()
            {
                _key = _issuer.GenerateKeyPair().OrThrow();
            }

            /// <summary>Gets the key that is built into the application of the users.</summary>
            public byte[] PublicKey => _key.PublicKey;

            /// <summary>The server has checked the password of the user before this. The claim shows that the keys are not the ones of somebody else.</summary>
            public SenderCertificate Certify(string name, Protocol.Handshake.PreKeyPublication publication, NameClaim claim)
            {
                _mailboxes[name] = [];
                return _issuer.Issue(name, publication, claim, _key.PrivateKey, TimeSpan.FromDays(1)).OrThrow();
            }

            public void SetTokenHash(string name, byte[] hash)
            {
                _tokenHashes[name] = hash;
            }

            public bool Deliver(string recipient, byte[] token, byte[] message)
            {
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(token), _tokenHashes[recipient]))
                {
                    return false;
                }

                _mailboxes[recipient].Enqueue(message);
                return true;
            }

            public byte[] Fetch(string name)
            {
                return _mailboxes[name].Dequeue();
            }
        }
    }
}
