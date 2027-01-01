// <copyright file="Program.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using System.Text;

namespace Lucinda.Samples.MultiDevice
{
    /// <summary>
    /// Alice has a phone and a laptop. The server stores device lists and pre-keys, and knows nothing else.
    /// </summary>
    internal static class Program
    {
        private static readonly Dictionary<string, DeviceList> DeviceLists = [];
        private static readonly Dictionary<(string User, uint Device), PreKeyPublication> PreKeys = [];

        private static void Main()
        {
            Console.OutputEncoding = Encoding.UTF8;
            using AccountMessaging phone = Create();
            using AccountMessaging laptop = Create();
            using AccountMessaging bob = Create();
            phone.CreateAccount().OrThrow();
            bob.CreateAccount().OrThrow();
            Publish("bob", bob);

            SampleProvider.Title("The laptop shows a QR code, and the phone scans it");
            byte[] code = laptop.CreateLinkRequest().OrThrow();
            Console.WriteLine($"The code has {code.Length} bytes");
            byte[] response = phone.AddDevice(code).OrThrow();
            laptop.CompleteLink(response).OrThrow();
            Publish("alice", phone);
            Publish("alice", laptop);
            Console.WriteLine($"The account has {phone.GetDeviceList().OrThrow().Devices.Count} devices");

            SampleProvider.Title("Alice writes on the phone. The laptop gets a copy");
            foreach (DeviceMessage message in Send(phone, "alice", "bob", "Hi Bob"))
            {
                AccountMessaging device = message.Recipient.Contact == "bob" ? bob : laptop;
                Show(message.Recipient.Contact == "bob" ? "Bob" : "Laptop", device, message.Message, "alice");
            }

            SampleProvider.Title("Bob answers. Both devices of Alice get the message");
            foreach (DeviceMessage message in Send(bob, "bob", "alice", "Hi Alice"))
            {
                bool isForPhone = message.Recipient.DeviceId == phone.DeviceId;
                Show(isForPhone ? "Phone" : "Laptop", isForPhone ? phone : laptop, message.Message, "bob");
            }

            string number = phone.GetSafetyNumber("bob").OrThrow();
            Console.WriteLine($"One safety number for all devices: {laptop.GetSafetyNumber("bob").OrThrow() == number && bob.GetSafetyNumber("alice").OrThrow() == number}");

            SampleProvider.Title("The laptop is stolen, and Alice removes it");
            phone.RemoveDevice(laptop.DeviceId).OrThrow();
            foreach (DeviceMessage message in Send(phone, "alice", "bob", "My laptop is gone"))
            {
                Show("Bob", bob, message.Message, "alice");
            }

            byte[] fromThief = laptop.Send("bob", "Send me money"u8.ToArray()).OrThrow().Messages[0].Message;
            Console.WriteLine($"Bob rejects the thief: {bob.Receive(fromThief).IsFailure}");
            Console.WriteLine($"Bob only sends to the phone: {Send(bob, "bob", "alice", "Oh no").Single().Recipient.DeviceId == phone.DeviceId}");
        }

        private static AccountMessaging Create()
        {
            return new AccountMessaging(new SecureMessagingOptions { CryptoProvider = SampleProvider.Current });
        }

        private static void Publish(string user, AccountMessaging device)
        {
            DeviceLists[user] = device.GetDeviceList().OrThrow();
            PreKeys[(user, device.DeviceId)] = device.CreatePreKeyPublication(10).OrThrow();
        }

        /// <summary>Starts the sessions that are missing, and encrypts the message for all devices.</summary>
        private static IReadOnlyList<DeviceMessage> Send(AccountMessaging device, string user, string contact, string text)
        {
            if (!device.ListContacts().Contains(contact))
            {
                device.SetDevices(contact, DeviceLists[contact]).OrThrow();
            }

            foreach (string? recipient in new[] { contact, null })
            {
                foreach (AccountDevice missing in device.GetDevicesWithoutSession(recipient).OrThrow())
                {
                    PreKeyBundle bundle = PreKeys[(recipient ?? user, missing.DeviceId)].TakeBundle();
                    device.InitializeSession(recipient, missing.DeviceId, bundle).OrThrow();
                }
            }

            return device.Send(contact, Encoding.UTF8.GetBytes(text)).OrThrow().Messages;
        }

        private static void Show(string who, AccountMessaging device, byte[] message, string sender)
        {
            CryptoResult<AccountMessage> result = device.Receive(message);
            if (result.ErrorCode == CryptoErrorCode.UnknownSender)
            {
                // The application asks the user for the name, or uses a sender certificate. The list of the server is the latest one.
                device.SetDevices(sender, DeviceLists[sender]).OrThrow();
                result = device.Receive(message);
            }

            AccountMessage received = result.OrThrow();
            string origin = received.SentTo == null ? $"from {received.Sender.Contact}" : $"copy for {received.SentTo}";
            Console.WriteLine($"{who}: {Encoding.UTF8.GetString(received.Data)} ({origin})");
        }
    }
}
