// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Samples.FilesAndBackup
{
    /// <summary>
    /// Alice sends Bob a video through the server. Then she loses her phone, and gets her account back on a new one.
    /// </summary>
    internal static class Program
    {
        private static readonly Dictionary<string, AccountMessaging> Phones = [];
        private static readonly Dictionary<string, DeviceList> DeviceLists = [];

        private static async Task Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            string server = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), $"lucinda-sample-{Guid.NewGuid():N}")).FullName;
            try
            {
                await RunAsync(server);
            }
            finally
            {
                Directory.Delete(server, recursive: true);
            }
        }

        private static async Task RunAsync(string server)
        {
            using AccountMessaging alice = Create();
            using AccountMessaging bob = Create();
            alice.CreateAccount().OrThrow();
            bob.CreateAccount().OrThrow();
            Publish("alice", alice);
            Publish("bob", bob);

            SampleProvider.Title("Alice uploads an encrypted video, and sends Bob the key");
            string video = Path.Combine(server, "video.mp4");
            await File.WriteAllBytesAsync(video, RandomNumberGenerator.GetBytes(5_000_000));
            StreamEncryption files = new(SampleProvider.Current);
            byte[] key = StreamEncryption.GenerateKey();
            string uploaded = Path.Combine(server, "4711");
            long size = (await files.EncryptFileAsync(video, uploaded, key)).OrThrow();
            Console.WriteLine($"The server stores {new FileInfo(uploaded).Length} bytes for {size}");
            byte[] message = Send(alice, "bob", [.. key, .. Encoding.UTF8.GetBytes("4711")]);

            byte[] received = Receive(bob, message, "alice");
            string name = Encoding.UTF8.GetString(received[StreamEncryption.KeySize..]);
            string copy = Path.Combine(server, "copy.mp4");
            (await files.DecryptFileAsync(Path.Combine(server, name), copy, received[..StreamEncryption.KeySize])).OrThrow();
            byte[] original = await File.ReadAllBytesAsync(video);
            byte[] downloaded = await File.ReadAllBytesAsync(copy);
            Console.WriteLine($"Bob has the same video: {original.SequenceEqual(downloaded)}");

            SampleProvider.Title("The connection breaks during the download");
            await using (FileStream stream = File.OpenWrite(uploaded))
            {
                stream.SetLength(stream.Length / 2);
            }

            CryptoResult<long> incomplete = await files.DecryptFileAsync(uploaded, copy, key);
            Console.WriteLine($"Error: {incomplete.Error}");
            Console.WriteLine($"Bob's copy is untouched: {new FileInfo(copy).Length == size}");

            SampleProvider.Title("Alice compares the safety number with Bob, and creates a backup");
            string number = bob.GetSafetyNumber("alice").OrThrow();
            alice.VerifySafetyNumber("bob", number).OrThrow();
            using RecoveryKey recoveryKey = RecoveryKey.Generate();
            byte[] backup = alice.CreateBackup(recoveryKey, "book club: bob"u8.ToArray()).OrThrow();
            string paper = recoveryKey.ToText();
            Console.WriteLine($"Alice writes down {paper.Split('-').Length} groups of {paper.Split('-')[0].Length} characters");

            SampleProvider.Title("Alice loses her phone, and types the key into a new one");
            using AccountMessaging newPhone = Create();
            CryptoResult<RecoveryKey> typingError = RecoveryKey.Parse((paper[0] == 'A' ? "B" : "A") + paper[1..]);
            Console.WriteLine($"Typing error: {typingError.Error}");
            using RecoveryKey typed = RecoveryKey.Parse(paper.ToLowerInvariant()).OrThrow();
            RestoredBackup restored = newPhone.RestoreBackup(backup, typed, DeviceLists["alice"]).OrThrow();
            Publish("alice", newPhone);
            Console.WriteLine($"Groups: {Encoding.UTF8.GetString(restored.ApplicationData)}");
            Console.WriteLine($"Bob is still verified: {newPhone.IsVerified("bob")}");

            byte[] text = Receive(bob, Send(newPhone, "bob", "This is my new phone"u8.ToArray()), "alice");
            Console.WriteLine($"Bob reads: {Encoding.UTF8.GetString(text)}");
            Console.WriteLine($"Bob sees the same safety number: {bob.GetSafetyNumber("alice").OrThrow() == number}");
            byte[] fromThief = Send(alice, "bob", "Send me money"u8.ToArray());
            Console.WriteLine($"Bob rejects the old phone: {bob.Receive(fromThief).IsFailure}");
        }

        private static AccountMessaging Create()
        {
            return new AccountMessaging(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
        }

        /// <summary>The server stores the latest device list. To keep the sample short it also knows the phones and asks them for pre-keys.</summary>
        private static void Publish(string user, AccountMessaging phone)
        {
            DeviceLists[user] = phone.GetDeviceList().OrThrow();
            Phones[user] = phone;
        }

        private static byte[] Send(AccountMessaging phone, string contact, byte[] data)
        {
            if (!phone.ListContacts().Contains(contact))
            {
                phone.SetDevices(contact, DeviceLists[contact]).OrThrow();
            }

            foreach (AccountDevice missing in phone.GetDevicesWithoutSession(contact).OrThrow())
            {
                phone.InitializeSession(contact, missing.DeviceId, Phones[contact].CreatePreKeyPublication(1).OrThrow().TakeBundle()).OrThrow();
            }

            return phone.Send(contact, data).OrThrow().Messages[0].Message;
        }

        private static byte[] Receive(AccountMessaging phone, byte[] message, string sender)
        {
            if (!phone.ListContacts().Contains(sender))
            {
                phone.SetDevices(sender, DeviceLists[sender]).OrThrow();
            }

            return phone.Receive(message).OrThrow().Data;
        }
    }
}
