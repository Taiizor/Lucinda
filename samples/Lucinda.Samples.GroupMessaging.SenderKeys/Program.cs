// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.SenderKeys;
using System.Text;

namespace Lucinda.Samples.GroupMessaging.SenderKeys
{
    /// <summary>
    /// A group in which every member encrypts a message once for everybody. The members send each other their sender keys through
    /// their pairwise sessions.
    /// </summary>
    internal static class Program
    {
        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            Member[] members = [new("alice"), new("bob"), new("carol")];
            Member alice = members[0];
            Member bob = members[1];
            Member carol = members[2];

            SampleProvider.Title("Everybody has a session with everybody");
            for (int i = 0; i < members.Length; i++)
            {
                for (int j = i + 1; j < members.Length; j++)
                {
                    Connect(members[i], members[j]);
                }
            }

            SampleProvider.Title("Everybody knows who belongs to the group, and sends its sender key to everybody");
            foreach (Member member in members)
            {
                Array.ForEach(members, other => _ = other != member && member.Group.AddParticipant(other.Name).OrThrow());
            }

            Array.ForEach(members, member => Distribute(member, members));

            byte[] message = alice.Group.Encrypt("Hello group!"u8.ToArray()).OrThrow();
            Console.WriteLine($"One message for all: {message.Length} bytes");
            Show(bob, message);
            Show(carol, message);
            Show(alice, bob.Group.Encrypt("Hi Alice"u8.ToArray()).OrThrow());

            SampleProvider.Title("Carol leaves");
            foreach (Member member in new[] { alice, bob })
            {
                member.Group.RemoveParticipant("carol");
                Console.WriteLine($"{member.Name} has to replace the key: {member.Group.IsRekeyRequired}");
                member.Group.ReKey().OrThrow();
            }

            Distribute(alice, [bob]);
            Distribute(bob, [alice]);
            message = alice.Group.Encrypt("Only for Bob"u8.ToArray()).OrThrow();
            Show(bob, message);
            Console.WriteLine($"carol: {carol.Group.Decrypt(message).Error}");
            Array.ForEach(members, member => member.Dispose());
        }

        private static void Connect(Member first, Member second)
        {
            first.Messaging.InitializeSession(second.Name, second.Messaging.CreatePreKeyBundle().OrThrow()).OrThrow();
            second.Messaging.ReceiveMessage(first.Name, first.Messaging.SendMessage(second.Name, "hello").OrThrow()).OrThrow();
            Console.WriteLine($"{first.Name} - {second.Name}");
        }

        private static void Distribute(Member sender, Member[] receivers)
        {
            foreach (Member receiver in receivers.Where(member => member != sender))
            {
                byte[] encryptedKey = sender.Messaging.SendGroupKey(receiver.Name, sender.Group).OrThrow();
                receiver.Messaging.ReceiveGroupKey(sender.Name, encryptedKey, receiver.Group).OrThrow();
            }
        }

        private static void Show(Member member, byte[] message)
        {
            ReceivedGroupMessage received = member.Group.Decrypt(message).OrThrow();
            Console.WriteLine($"{member.Name} reads from {received.SenderId}: {Encoding.UTF8.GetString(received.Data)}");
        }

        private sealed class Member : IDisposable
        {
            public Member(string name)
            {
                Name = name;
                Messaging = new SecureMessaging(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
                Messaging.CreateIdentity().OrThrow();
                Group = new GroupSession("book club", name, new GroupSessionOptions { CryptoProvider = SampleProvider.Current });
                Group.Initialize().OrThrow();
            }

            public string Name { get; }

            public SecureMessaging Messaging { get; }

            public GroupSession Group { get; }

            public void Dispose()
            {
                Group.Dispose();
                Messaging.Dispose();
            }
        }
    }
}
