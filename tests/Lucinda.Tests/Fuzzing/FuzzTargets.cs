// <copyright file="FuzzTargets.cs" company="Lucinda">
// Copyright (c) Lucinda. All rights reserved.
// Licensed under the MIT license. See LICENSE file in the project root for full license information.
// </copyright>

using Lucinda.Abstractions;
using Lucinda.Asymmetric;
using Lucinda.BouncyCastle;
using Lucinda.Internal;
using Lucinda.Protocol;
using Lucinda.Protocol.Accounts;
using Lucinda.Protocol.Handshake;
using Lucinda.Protocol.SenderKeys;
using Lucinda.Providers;
using Lucinda.Tests.Messaging;
using System.Security.Cryptography;
using System.Text;

namespace Lucinda.Tests.Fuzzing
{
    /// <summary>
    /// Everything that reads data from strangers, from a server or from a storage. The keys and states come from the files in Formats, so that the same input always
    /// does the same.
    /// </summary>
    internal static partial class FuzzTargets
    {
        private static readonly FormatFile File = FormatFile.Load(CipherSuite.P384MLKem1024);
        private static readonly ICryptoProvider Provider = TestSetup.DefaultProvider;
        private static readonly SuiteContext Suite = SuiteContext.Create(CipherSuite.P384MLKem1024, Provider);

        public static IReadOnlyList<FuzzTarget> Create()
        {
            return
            [
                .. Messages(),
                .. Groups(),
                .. Accounts(),
                .. Files(),
                .. Keys(),
                .. Structures(),
                .. Providers(),
                .. Transparency(),
            ];
        }

        private static IEnumerable<FuzzTarget> Messages()
        {
            byte[] first = File["first/message"];
            byte[] later = File["later/to-bob"];
            SecureMessaging newBob = OpenSessions("first/bob");
            SecureMessaging bob = OpenSessions("later/bob");
            yield return new("first-message", [first], data => ResetAfterSuccess(ref newBob, "first/bob", newBob.ReceiveSealed(data).IsSuccess));
            yield return new("later-message", [later], data => ResetAfterSuccess(ref bob, "later/bob", bob.ReceiveSealed(data).IsSuccess));
            yield return new("named-message", [later], data => ResetAfterSuccess(ref bob, "later/bob", bob.ReceiveMessage("alice", data).IsSuccess));
            yield return new("identify-sender", [first, later], data => newBob.IdentifySender(data));
            yield return new("publication", [File["first/publication"]], data =>
            {
                CryptoResult<PreKeyPublication> publication = PreKeyPublication.FromBytes(data);
                if (publication.IsSuccess)
                {
                    RequireSame(data, publication.Value.ToBytes());
                    PreKeyBundle bundle = publication.Value.TakeBundle();
                    RequireSame(bundle.ToBytes(), PreKeyBundle.FromBytes(bundle.ToBytes()).Value.ToBytes());
                    using SecureMessaging carol = new(new SecureMessagingOptions { CryptoProvider = Provider });
                    carol.ImportIdentity(Identity()).Ok();
                    carol.InitializeSession("bob", bundle);
                }
            });
            yield return new("name-claim", [File["account/claim"]], data =>
            {
                CryptoResult<NameClaim> claim = NameClaim.FromBytes(data);
                if (claim.IsSuccess)
                {
                    RequireSame(data, claim.Value.ToBytes());
                }
            });
            yield return new("certificate", [Certificate()], data =>
            {
                CryptoResult<SenderCertificate> certificate = SenderCertificate.FromBytes(data);
                if (certificate.IsSuccess)
                {
                    RequireSame(data, certificate.Value.ToBytes());
                }
            });
        }

        private static IEnumerable<FuzzTarget> Groups()
        {
            GroupSessionOptions options = new() { CryptoProvider = Provider, Clock = new TestClock().Read };
            GroupSession bob = GroupSession.ImportState(File["group/bob"], MessagingUser.StorageKey, options).Ok();
            GroupSession newMember = GroupSession.ImportState(File["group/new-member"], MessagingUser.StorageKey, options).Ok();
            yield return new("group-message", [File["group/message"]], data =>
            {
                bob.Recognizes(data);
                if (bob.Decrypt(data).IsSuccess)
                {
                    bob = GroupSession.ImportState(File["group/bob"], MessagingUser.StorageKey, options).Ok();
                }
            });
            yield return new("group-key", [File["group/distribution"]], data =>
            {
                if (newMember.ProcessDistributionMessage("alice", data).IsSuccess)
                {
                    newMember = GroupSession.ImportState(File["group/new-member"], MessagingUser.StorageKey, options).Ok();
                }
            });
        }

        private static IEnumerable<FuzzTarget> Accounts()
        {
            AccountMessaging bob = OpenAccount("account/bob");
            AccountMessaging phone = OpenAccount("account/phone");
            AccountMessaging newLaptop = OpenAccount("account/new-laptop");
            using RecoveryKey key = RecoveryKey.Parse(Encoding.UTF8.GetString(File["backup/key"])).Ok();
            byte[] recoveryKey = key.ToBytes();
            yield return new("account-message", [File["account/message"]], data => ResetAfterSuccess(ref bob, "account/bob", bob.Receive(data).IsSuccess));
            yield return new("account-sender", [File["account/message"]], data => bob.IdentifySender(data));
            yield return new("device-list", [phone.GetDeviceList().Ok().ToBytes()], data =>
            {
                CryptoResult<DeviceList> list = DeviceList.FromBytes(data);
                if (list.IsSuccess)
                {
                    RequireSame(data, list.Value.ToBytes());
                    ResetAfterSuccess(ref bob, "account/bob", bob.SetDevices("somebody", list.Value).IsSuccess);
                }
            });
            yield return new("link-request", [File["account/request"]], data => ResetAfterSuccess(ref phone, "account/phone", phone.AddDevice(data).IsSuccess));
            yield return new("link-response", [File["account/response"]], data =>
            {
                newLaptop.LinkSecret ??= File["account/secret"];
                ResetAfterSuccess(ref newLaptop, "account/new-laptop", newLaptop.CompleteLink(data).IsSuccess);
            });
            yield return new("backup", [File["backup/data"]], data =>
            {
                using RecoveryKey sameKey = RecoveryKey.FromBytes(recoveryKey);
                ResetAfterSuccess(ref newLaptop, "account/new-laptop", newLaptop.RestoreBackup(data, sameKey, null).IsSuccess);
            });
            yield return new("recovery-key", [File["backup/key"]], data =>
            {
                CryptoResult<RecoveryKey> parsed = RecoveryKey.Parse(Encoding.UTF8.GetString(data));
                if (parsed.IsSuccess)
                {
                    RequireSame(parsed.Value.ToBytes(), RecoveryKey.Parse(parsed.Value.ToText()).Ok().ToBytes());
                }
            });
        }

        private static IEnumerable<FuzzTarget> Files()
        {
            EndToEndEncryption encryption = new(new EndToEndEncryptionOptions { CryptoProvider = Provider });
            StreamEncryption streams = new(Provider);
            byte[] recipient = File["data/recipient"];
            byte[] sender = File["data/sender-public"];
            yield return new("encrypted-data", [File["data/encrypted"], File["data/encrypted-and-signed"]], data =>
            {
                encryption.DecryptData(data, recipient, [7]);
                encryption.DecryptAndVerify(data, recipient, sender, [7]);
            });
            yield return new("signature", [File["data/signature"]], data => encryption.VerifySignature([1, 2, 3, 4], data, sender));
            yield return new("stream", [File["stream/symmetric"]], data => Complete(streams.DecryptAsync(new MemoryStream(data), Stream.Null, File["stream/key"], [7])));
            yield return new("stream-for-recipient", [File["stream/for-recipient"]], data =>
                Complete(encryption.DecryptStreamAsync(new MemoryStream(data), Stream.Null, File["stream/recipient"], [7])));
            yield return new("hybrid-data", [new HybridEncryptedData([1, 2], [3, 4]).ToBytes()], data => HybridEncryptedData.FromBytes(data));
        }

        private static IEnumerable<FuzzTarget> Keys()
        {
            EndToEndEncryption encryption = new(new EndToEndEncryptionOptions { CryptoProvider = Provider });
            byte[] encrypted = File["data/encrypted"];
            yield return new("public-key", [File["data/recipient-public"]], data => encryption.EncryptData([1], data));
            yield return new("private-key", [File["data/recipient"]], data => encryption.DecryptData(encrypted, data, [7]));
            yield return new("signing-key", [File["data/sender"]], data => encryption.SignData([1], data));
            yield return new("identity", [Identity()], data =>
            {
                using SecureMessaging messaging = new(new SecureMessagingOptions { CryptoProvider = Provider });
                messaging.ImportIdentity(data);
            });
            if (!OperatingSystem.IsBrowser())
            {
                using RsaEncryption rsa = new(2048);
                yield return new("rsa-key", [rsa.ExportPublicKey(KeyFormat.RsaParameters).Ok(), rsa.ExportPublicKey(KeyFormat.Pem).Ok()], data =>
                {
                    using RsaEncryption other = new();
                    other.ImportPublicKey(data, KeyFormat.RsaParameters);
                    other.ImportPublicKey(data, KeyFormat.Pem);
                });
            }
        }

        /// <summary>
        /// These structures are inside of authenticated data. Somebody with whom the user has a session can still choose their content. Two different inputs must not
        /// mean the same, so writing the result has to give the input back.
        /// </summary>
        private static IEnumerable<FuzzTarget> Structures()
        {
            DeviceList devices = DeviceList.FromBytes(AccountDevices()).Ok();
            Contact contact = Contact.Create(Suite, "bob", devices).WithKnowledge(1, _ => new DeviceKnowledge(new byte[16], new byte[16], true)) with { Pending = devices, Other = devices, Removed = [new byte[32]], VerifiedBy = new byte[64] };
            CopiedRecipient recipient = new("bob", contact.AccountDigest, true);
            yield return new("message-content", [MessageContent.Encode(ContentKind.Application, 1, [1, 2, 3])], data => Parse(() =>
            {
                MessageContent.Decode(data);
                return null;
            }));
            yield return new(
                "account-content",
                [
                    new AccountContent(new byte[32], new byte[16], devices, devices, AccountContentKind.Data, null, [1]).ToBytes(),
                    new AccountContent(new byte[32], new byte[16], null, null, AccountContentKind.Copy, recipient, [1]).ToBytes(),
                ],
                data => Parse(() => (data, AccountContent.Read(data).ToBytes())));
            yield return new("contact", [contact.Serialize(Suite)], data => Parse(() => (data, Contact.Deserialize(Suite, data).Serialize(Suite))));
            yield return new("sealed-identity", [new SealedIdentity(new PublicIdentity(Suite, File["data/recipient-public"][4..53], new byte[64]), [1]).ToBytes()], data => Parse(() =>
            {
                SealedIdentity.Read(Suite, data);
                return null;
            }));
            byte[] first = File["first/message"];
            yield return new("handshake", [first[4..]], data => Parse(() =>
            {
                WireReader reader = new(data);
                byte[] header = HandshakeHeader.Read(Suite, reader).ToBytes();
                return (data[..reader.Position], header);
            }));
            yield return new("stored-session", StoredRecords("later/bob", "peer"), data => Parse(() =>
            {
                // The storage is authenticated, and its content does not have to be unique.
                PeerRecord.Deserialize(Suite, data).Serialize(Suite);
                return null;
            }));
            yield return new("stored-pre-keys", StoredRecords("later/bob", "prekeys"), data => Parse(() =>
            {
                WireReader reader = new(data);
                Suite.ReadHeader(reader);
                PreKeyStore store = PreKeyStore.Read(reader);
                reader.End();
                using WireWriter writer = new();
                Suite.WriteHeader(writer);
                store.Write(writer);
                return null;
            }));
            yield return new("erasure-code", [[.. Enumerable.Range(0, 200).Select(i => (byte)i)]], CheckErasureCode);
        }

        /// <summary>The implementations of .NET and BouncyCastle have to accept the same, and to give the same results.</summary>
        private static IEnumerable<FuzzTarget> Providers()
        {
            if (OperatingSystem.IsBrowser())
            {
                yield break;
            }

            ICryptoProvider native = DotNetCryptoProvider.Instance;
            ICryptoProvider managed = BouncyCastleCryptoProvider.Instance;
            IKeyAgreement nativeAgreement = native.GetKeyAgreement(KeyAgreementAlgorithm.EcdhP384)!;

            // The package offers these two only in browsers.
            IKeyAgreement managedAgreement = P384.Agreement;
            byte[] privateKey = Vector(File["data/recipient"], 1);
            byte[] publicKey = File["data/recipient-public"][4..53];
            yield return new("p384-point", [publicKey], data => Compare(
                () => nativeAgreement.DeriveSharedSecret(privateKey, data),
                () => managedAgreement.DeriveSharedSecret(privateKey, data)));

            ISignatureScheme nativeSignature = native.GetSignature(SignatureAlgorithm.EcdsaP384)!;
            ISignatureScheme managedSignature = P384.Signature;
            byte[] signer = File["data/sender-public"][4..53];
            byte[] message = [1, 2, 3, 4];
            byte[] signature = managedSignature.Sign(Vector(Vector(File["data/sender"], 1), 0), message);
            yield return new("p384-signature", [[.. signer, .. signature]], data =>
            {
                // AFL++ does not accept a target that returns without doing anything, and short inputs belong to the test as well.
                int length = Math.Min(signer.Length, data.Length);
                Compare(
                    () => [nativeSignature.Verify(data[..length], message, data[length..]) ? (byte)1 : (byte)0],
                    () => [managedSignature.Verify(data[..length], message, data[length..]) ? (byte)1 : (byte)0]);
            });

            if (DotNetCryptoProvider.IsPostQuantumSupported)
            {
                IKeyEncapsulation nativeKem = native.GetKeyEncapsulation(KeyEncapsulationAlgorithm.MLKem1024)!;
                IKeyEncapsulation managedKem = managed.GetKeyEncapsulation(KeyEncapsulationAlgorithm.MLKem1024)!;
                using AsymmetricKeyPair pair = managedKem.GenerateKeyPair();
                byte[] seed = pair.PrivateKey;
                managedKem.Encapsulate(pair.PublicKey, out byte[] ciphertext, out _);
                yield return new("kem-ciphertext", [ciphertext], data => Compare(() => nativeKem.Decapsulate(seed, data), () => managedKem.Decapsulate(seed, data)));
                yield return new("kem-key", [pair.PublicKey], data => Compare(
                    () =>
                    {
                        nativeKem.Encapsulate(data, out _, out _);
                        return [];
                    },
                    () =>
                    {
                        managedKem.Encapsulate(data, out _, out _);
                        return [];
                    }));
            }
        }

        /// <summary>The input selects which chunks arrive, and in which order. The data has to come back in every case.</summary>
        private static void CheckErasureCode(byte[] input)
        {
            const int ChunkSize = 72;
            const int DataSize = 1184;
            int needed = ErasureCode.RequiredChunks(DataSize, ChunkSize);
            if (input.Length < 2 * needed)
            {
                return;
            }

            byte[] data = new byte[DataSize];
            Buffer.BlockCopy(input, 0, data, 0, Math.Min(input.Length, DataSize));
            List<ushort> numbers = [];
            for (int i = 0; i + 1 < input.Length && numbers.Count < needed; i += 2)
            {
                ushort number = (ushort)((input[i] << 8) | input[i + 1]);
                if (!numbers.Contains(number))
                {
                    numbers.Add(number);
                }
            }

            if (numbers.Count == needed)
            {
                RequireSame(data, ErasureCode.Decode([.. numbers.Select(number => (number, ErasureCode.Encode(data, ChunkSize, number)))], DataSize, ChunkSize));
            }
        }

        private static void Parse(Func<(byte[] Input, byte[] Output)?> parse)
        {
            try
            {
                if (parse() is { } result)
                {
                    RequireSame(result.Input, result.Output);
                }
            }
            catch (Exception ex) when (ex is ProtocolException or CryptographicException)
            {
                // The input was rejected, as it should be.
            }
        }

        private static void Compare(Func<byte[]> first, Func<byte[]> second)
        {
            byte[]? a = ResultOf(first);
            byte[]? b = ResultOf(second);
            if (a == null != (b == null) || (a != null && !a.AsSpan().SequenceEqual(b)))
            {
                throw new FuzzFindingException($"The implementations disagree: {Describe(a)} and {Describe(b)}.");
            }

            static byte[]? ResultOf(Func<byte[]> function)
            {
                try
                {
                    return function();
                }
                catch (Exception ex) when (ex is ProtocolException or CryptographicException)
                {
                    return null;
                }
            }

            static string Describe(byte[]? value)
            {
                return value == null ? "rejected" : Convert.ToHexString(value);
            }
        }

        private static void RequireSame(byte[] expected, byte[] actual)
        {
            if (!expected.AsSpan().SequenceEqual(actual))
            {
                throw new FuzzFindingException($"{Convert.ToHexString(expected)} became {Convert.ToHexString(actual)}.");
            }
        }

        private static void Complete(Task<CryptoResult<long>> task)
        {
            // Streams in memory complete at once.
            task.GetAwaiter().GetResult();
        }

        private static void ResetAfterSuccess(ref SecureMessaging messaging, string name, bool succeeded)
        {
            if (succeeded)
            {
                messaging.Dispose();
                messaging = OpenSessions(name);
            }
        }

        private static void ResetAfterSuccess(ref AccountMessaging messaging, string name, bool succeeded)
        {
            if (succeeded)
            {
                messaging.Dispose();
                messaging = OpenAccount(name);
            }
        }

        private static SecureMessaging OpenSessions(string name)
        {
            return new SecureMessaging(Options(name));
        }

        private static AccountMessaging OpenAccount(string name)
        {
            return new AccountMessaging(Options(name));
        }

        private static SecureMessagingOptions Options(string name)
        {
            return new SecureMessagingOptions
            {
                CryptoProvider = Provider,
                Clock = new TestClock().Read,
                SessionStorage = File.Storage(name),
                StorageKey = MessagingUser.StorageKey,
                SenderCertificateKeys = [File["account/issuer"]],
            };
        }

        /// <summary>Decrypts the records of one kind.</summary>
        private static byte[][] StoredRecords(string name, string kind)
        {
            SynchronousStorage storage = new(File.Storage(name));
            SealedStorage opened = SealedStorage.Open(storage, Suite.Cipher, MessagingUser.StorageKey).AsTask().GetAwaiter().GetResult();
            List<byte[]> records = [];
            IAsyncEnumerator<byte[]> all = opened.LoadAll(kind).GetAsyncEnumerator();
            while (all.MoveNextAsync().AsTask().GetAwaiter().GetResult())
            {
                records.Add(all.Current);
            }

            return records.Count > 0 ? [.. records] : throw new InvalidOperationException($"There is no record of the kind {kind}.");
        }

        private static byte[] Identity()
        {
            using SecureMessaging alice = OpenSessions("first/alice");
            return alice.ExportIdentity().Ok();
        }

        private static byte[] AccountDevices()
        {
            using AccountMessaging phone = OpenAccount("account/phone");
            return phone.GetDeviceList().Ok().ToBytes();
        }

        /// <summary>The keys are new each time, but a certificate is only parsed here.</summary>
        private static byte[] Certificate()
        {
            SenderCertificateIssuer issuer = new(provider: Provider) { Clock = new TestClock().Read };
            using AsymmetricKeyPair key = issuer.GenerateKeyPair().Ok();
            using AccountMessaging phone = OpenAccount("account/phone");
            return issuer.Issue("alice", phone.GetDeviceList().Ok(), phone.ClaimName("alice").Ok(), key.PrivateKey, TimeSpan.FromDays(1)).Ok().ToBytes();
        }

        /// <summary>Reads one of the vectors at the start of a serialized private key.</summary>
        private static byte[] Vector(byte[] data, int index)
        {
            WireReader reader = new(data);
            if (data[0] == SuiteContext.FormatVersion)
            {
                reader.Raw(4);
            }

            for (int i = 0; i < index; i++)
            {
                reader.Vector();
            }

            return reader.Vector();
        }
    }
}
