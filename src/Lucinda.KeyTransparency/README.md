# Lucinda.KeyTransparency

Somebody who runs a messenger can give Bob a wrong key for Alice, and read along. Comparing safety numbers prevents that, but few people do it. With key transparency, the keys of all users are in a public log that can only grow. Bob gets a proof that he sees the same key as everybody else, and Alice gets a proof that nobody has added a key in her name.

This package implements [draft-ietf-keytrans-protocol-06](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/06/) of the IETF for [Lucinda](https://www.nuget.org/packages/Lucinda): both cipher suites, the three deployment modes, and credentials.

**This is a preview.** Please read [what it does not do](#what-it-does-not-do) before you use it.

## Publish and search

The log runs on a server. Applications contain its configuration, which has the public keys:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static void RunServer(TransparencyLog log, byte[] data, string signedInUser)
{
    TransparencyRequest request = TransparencyRequest.Import(data).Value;

    // Only the owner of a name may change it. The server has to know who has sent the request.
    CryptoResult<byte[]> answer = request.RequiresOwner && request.Label == signedInUser ? log.AnswerOwner(request) : log.Answer(request);

    // Store all new entries before the answer leaves the server: a log that forgets an entry looks dishonest.
    for (ulong position = CountStoredEntries(); position < log.Size; position++)
    {
        StoreEntry(position, log.ExportEntry(position));
    }

    Send(answer.Value);
}

static ulong CountStoredEntries() => 0;
static void StoreEntry(ulong position, byte[] entry) => Console.WriteLine($"{position}: {entry.Length} bytes");
static void Send(byte[] answer) => Console.WriteLine($"{answer.Length} bytes");
```

Create a log once with `TransparencyLog.Create`, and give `log.Configuration.Export()` to the applications. After a restart, `TransparencyLog.Import` opens it again with the data from `ExportKeys` and `ExportEntry`. Call `Refresh` regularly, by default more often than once per hour: users do not accept a log without recent entries.

Alice publishes the fingerprint of her account, and Bob searches it:

```csharp
using Lucinda;
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Protocol.Accounts;

static void Publish(TransparencyClient client, AccountMessaging account, Func<byte[], byte[]> askLog)
{
    TransparencyRequest request = client.CreateOwnerInitRequest("alice").Value;
    client.ProcessOwnerInitResponse(request, askLog(request.Export()));

    request = client.CreateUpdateRequest("alice", account.GetDeviceList().Value.GetTransparencyValue()).Value;
    CryptoResult<TransparencyUpdateResult> update = client.ProcessUpdateResponse(request, askLog(request.Export()));
    Console.WriteLine(update.IsSuccess && update.Value.IsOwnUpdate ? "Published" : "Somebody else has used this name.");
}

static void AddContact(TransparencyClient client, AccountMessaging account, DeviceList devicesFromServer, NameClaim claimFromServer, Func<byte[], byte[]> askLog)
{
    TransparencyRequest request = client.CreateSearchRequest("alice").Value;
    CryptoResult<TransparencySearchResult> found = client.ProcessSearchResponse(request, askLog(request.Export()));
    if (found.IsSuccess && account.SetProvenDevices("alice", devicesFromServer, claimFromServer, found.Value.Value).IsSuccess)
    {
        Console.WriteLine("This is the same account that everybody sees.");
    }
}
```

The claim is the result of `account.ClaimName("alice")`, which Alice uploads together with her devices. The log alone only shows that everybody sees the same value. Mallory could publish the value of
Alice under her own name, and messages of Alice would then seem to come from Mallory.

The client remembers what it has seen of the log, and this is what protects the user. Store `client.Export()` encrypted after every answer, and restore it with `TransparencyClient.Import`.

## Monitoring

Nobody can prevent the operator from adding a wrong key. What the log achieves is that somebody notices it, if all applications look regularly, about once a day:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static void CheckLog(TransparencyClient client, Func<byte[], byte[]?> askLog, Action<string> alarm)
{
    // The own names: is there a key that this user has not published?
    foreach (string label in client.OwnedLabels)
    {
        TransparencyRequest request = client.CreateUpdateRequest(label).Value;
        if (askLog(request.Export()) is { } news && client.ProcessUpdateResponse(request, news) is { IsSuccess: true } update)
        {
            alarm($"{update.Value.Versions.Count} new keys for {label}. Did you use another device?");
        }

        request = client.CreateOwnerMonitorRequest(label).Value;
        CryptoResult<bool> isComplete = client.ProcessOwnerMonitorResponse(request, askLog(request.Export())!);
        if (isComplete.IsFailure || !isComplete.Value)
        {
            alarm($"The log has not proven the key of {label}: {(isComplete.IsFailure ? isComplete.Error : "its answer is incomplete")}");
        }
    }

    // The contacts whose keys are so new that they may not have checked them yet
    foreach (string label in client.MonitoredLabels)
    {
        TransparencyRequest request = client.CreateMonitorRequest(label).Value;
        CryptoResult<bool> result = client.ProcessMonitorResponse(request, askLog(request.Export())!);
        if (result.IsFailure)
        {
            alarm($"The key of {label} is wrong: {result.Error}");
        }
    }
}
```

An update without values asks for versions that the client does not know. The server refuses it when there are none, and here `askLog` returns `null` for that.

## Without telling the server who talks to whom

A search tells the log for whom Bob is looking. Instead, Alice can send a credential with her first message, and Bob verifies it without any request:

- `log.CreateCredential("alice")` creates it for Alice.
- `client.VerifyCredential` returns the proven value. Bob needs the recent entries of the log for it, which he gets regularly with `CreateDistinguishedRequest`. They are the same for everybody and do not reveal anything.
- When Alice has changed her key only recently, `IsConfirmed` is `false`. `client.PendingCredentials` shows when the confirmation from `log.CreateCredentialUpdate` is necessary.

Two users can also compare `ExportDistinguishedHead` with each other, for example inside of their messages. `CompareDistinguishedHead` notices when the log shows them different histories.

## A third party

| Mode | Who runs the log | Who watches it | What users have to do |
| --- | --- | --- | --- |
| `ContactMonitoring` | you | only the users | monitor new keys of contacts |
| `ThirdPartyAuditing` | you | a `TransparencyAuditor` of somebody else signs the log | nothing |
| `ThirdPartyManagement` | somebody else | your `TransparencyServiceOperator` signs every key | nothing |

Owners monitor their names in every mode. Generate the keys of the third party first, and put the public key into `TransparencyLogOptions`. Both modes only help as long as the two parties do not work together.

## Size and speed

Measured with a log of 20,000 users and about 1,000 entries, on .NET 11:

| | P-256 | Ed25519 |
| --- | --- | --- |
| Answer to a search | about 2 KB | about 2.5 KB |
| A credential | 1.2 KB | 0.9 KB |
| The client verifies an answer | 1 to 2 ms | 7 ms |
| The log creates an answer | 1 ms | 4 ms |

The proofs grow with the logarithm of the number of users and entries. The values for Ed25519 are from a log with 3,000 users. What the client remembers has a few kilobytes.

## What it does not do

- **It does not protect anybody by itself.** Somebody has to run the log, applications have to monitor it, and in the two modes with a third party somebody really independent has to take part.
- **It is not final.** The draft can change, and then a new version of this package will not understand old logs. There are no official test vectors. The functions of RFC 9381 are tested with the vectors of the RFC. The rest is tested with the example in the draft, with a dishonest log, and with a second implementation that was written from the draft alone: both agree about the content of the proofs for 100,000 random requests. Nobody has tried it with the software of somebody else.
- **It does not resist quantum computers, and its curves are at the end of their life.** Both suites of the draft use 256-bit curves, P-256 or Ed25519. NIST has deprecated them, and disallows them for new protection after 2027 ([timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines)). A stronger suite needs a new version of the draft; this package does not invent one. Whoever breaks the curve can forge the signature of the log. Messages stay protected by the post-quantum keys of Lucinda, and safety numbers work independently of the log.
- **It does not replace safety numbers.** `SetProvenDevices` does not mark a contact as verified.
- **The log is for tests and small services.** It keeps everything in memory, answers one request at a time, and never deletes old entries.
- **Anybody who can ask the log for a name learns whether it exists and how often it has changed.** The server has to decide who may ask.

## Where the draft leaves a choice

- Labels are text in UTF-8, with at most 255 bytes.
- The ten newest distinguished entries count as recent.
- A request begins with one byte for its type, and then follows the structure of the draft. The answers are exactly the structures of the draft.
- A contact that has found two versions of a label one after the other only monitors the newer one when its position is below the older one. The algorithm in section 8.2 would otherwise reject an honest log.
- An entry can only add 100 versions to a label, and skip 100 more.
- A proof omits lookups after an update (section 9.1, step 4) only when step 2 was carried out. An owner without a starting position does not check distinguished entries twice (section 8.2, step 2.4). The root of an empty prefix tree consists of zeros.
- The answer to a search for an old version can contain commitments to newer ones, which nothing proves. The client ignores them.
