# Lucinda.KeyTransparency

Somebody who runs a messenger can give Bob a wrong key for Alice, and read along. Comparing safety numbers prevents that, but few people do it. With key transparency, the keys of all users are in a public log that can only grow. Bob gets a proof for the key of Alice, and Alice sees every key that the log contains in her name. When both see the same log, nobody can give Bob a wrong key without Alice noticing it.

This package implements [draft-ietf-keytrans-protocol-06](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/06/) of the IETF for [Lucinda](https://www.nuget.org/packages/Lucinda): both cipher suites, the three deployment modes, and credentials.

**This is a preview.** Please read [what it does not do](#what-it-does-not-do) before you use it.

## Publish and search

The log runs on a server. Applications contain its configuration, which has the public keys:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static CryptoResult<byte[]> AnswerRequest(TransparencyLog log, byte[] data, string? signedInUser)
{
    CryptoResult<TransparencyRequest> request = TransparencyRequest.Import(data);
    if (request.IsFailure)
    {
        return CryptoResult<byte[]>.Failure(request.Error!, request.ErrorCode);
    }

    // Only the owner of a name may change it. The server has to know who has sent the request.
    CryptoResult<byte[]> answer = request.Value.Label == signedInUser ? log.AnswerOwner(request.Value) : log.Answer(request.Value);

    // Store all new entries before the answer leaves the server, or before an auditor gets them: a log that forgets an entry looks dishonest.
    for (ulong position = CountStoredEntries(); position < log.Size; position++)
    {
        StoreEntry(position, log.ExportEntry(position));
    }

    // An error is normal, for example when somebody asks for a name that does not exist, or when an owner asks for news and there are none.
    return answer;
}

static ulong CountStoredEntries() => 0;
static void StoreEntry(ulong position, byte[] entry) => Console.WriteLine($"{position}: {entry.Length} bytes");
```

Create a log once with `TransparencyLog.Create`, and give `log.Configuration.Export()` to the applications. After a restart, `TransparencyLog.Import` opens it again with the data from `ExportKeys` and `ExportEntry`. Call `Refresh` regularly, by default more often than once per hour: users do not accept a log without recent entries.

Alice publishes the fingerprint of her account, and Bob searches it:

```csharp
using Lucinda;
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;
using Lucinda.Protocol.Accounts;

static bool Publish(TransparencyClient client, AccountMessaging account, Func<byte[], CryptoResult<byte[]>> askLog)
{
    if (!client.OwnedLabels.Contains("alice"))
    {
        TransparencyRequest start = client.CreateOwnerInitRequest("alice").Value;
        if (askLog(start.Export()) is not { IsSuccess: true } state || client.ProcessOwnerInitResponse(start, state.Value).IsFailure)
        {
            return false;
        }
    }

    byte[] key = account.GetDeviceList().Value.GetTransparencyValue();
    for (int attempt = 0; attempt < 10; attempt++)
    {
        TransparencyRequest request = client.CreateUpdateRequest("alice", key).Value;
        if (askLog(request.Export()) is not { IsSuccess: true } answer || client.ProcessUpdateResponse(request, answer.Value) is not { IsSuccess: true } update)
        {
            return false;
        }

        if (update.Value.IsOwnUpdate)
        {
            // Now call CheckLog, which shows whether the key is really there.
            return true;
        }

        Console.WriteLine("The name already has another key. Did you have an account before?");
    }

    return false;
}

static bool AddContact(TransparencyClient client, AccountMessaging account, DeviceList devicesFromServer, NameClaim claimFromServer, Func<byte[], CryptoResult<byte[]>> askLog)
{
    TransparencyRequest request = client.CreateSearchRequest("alice").Value;
    return askLog(request.Export()) is { IsSuccess: true } answer
        && client.ProcessSearchResponse(request, answer.Value) is { IsSuccess: true } found
        && account.SetProvenDevices("alice", devicesFromServer, claimFromServer, found.Value).IsSuccess;
}
```

`askLog` sends a request to the server, and returns the answer. When the log refuses the request, it returns the error of the log, which is `CryptoErrorCode.InvalidArgument`. When the server cannot be reached, it returns `CryptoErrorCode.General`. When `AddContact` returns `false`, try it again later, and do not use the devices until then.

The claim is the result of `account.ClaimName("alice")`, which Alice uploads together with her devices. The log alone does not show that the value belongs to her: Mallory could publish the value of Alice under her own name, and messages of Alice would then seem to come from Mallory.

In a log with an auditor, `found.Value.RequiresAudit` can be `true`. Then search again after `MaximumAuditorLag`, because the auditor has not seen the entry yet, and a dishonest log could drop it before.

The client remembers what it has seen of the log, and this is what protects the user. Store `client.Export()` encrypted after every answer, and restore it with `TransparencyClient.Import`.

## Monitoring

Nobody can prevent the operator from adding a wrong key. What the log achieves is that somebody notices it, if all applications look regularly, about once a day:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static bool CheckLog(TransparencyClient client, Func<byte[], CryptoResult<byte[]>> askLog, byte[] ownKey, Action<string> alarm)
{
    bool isEverythingChecked = true;

    // The own names: is there a key that this user has not published?
    foreach (string label in client.OwnedLabels)
    {
        // One answer contains only some of the proofs, so this can take several rounds after the holidays.
        bool isComplete = false;
        for (int round = 0; round < 100 && !isComplete; round++)
        {
            TransparencyRequest request = client.CreateUpdateRequest(label).Value;
            if (askLog(request.Export()) is { IsSuccess: true } news && Check(client.ProcessUpdateResponse(request, news.Value), label, alarm) is { IsSuccess: true } update
                && update.Value.Versions.Any(version => !version.Value.SequenceEqual(ownKey)))
            {
                alarm($"There is another key for {label}. Did you create a new account?");
            }

            request = client.CreateOwnerMonitorRequest(label).Value;
            CryptoResult<byte[]> proof = askLog(request.Export());
            if (proof.ErrorCode == CryptoErrorCode.InvalidArgument)
            {
                // The log refuses the request, for example because somebody on the way has invented a version in an earlier answer.
                client.ForgetUnprovenVersions(label);
            }

            if (proof.IsFailure || Check(client.ProcessOwnerMonitorResponse(request, proof.Value), label, alarm) is not { IsSuccess: true } monitored)
            {
                // Without an answer, or after an error, try it again later.
                break;
            }

            isComplete = monitored.Value;
        }

        // What contacts see now. This repeats the alarm until the key is right again.
        TransparencyRequest search = client.CreateSearchRequest(label).Value;
        if (askLog(search.Export()) is { IsSuccess: true } answer && Check(client.ProcessSearchResponse(search, answer.Value), label, alarm) is { IsSuccess: true } current
            && !current.Value.Value.SequenceEqual(ownKey))
        {
            alarm($"There is another key for {label}. Did you create a new account?");
        }

        isEverythingChecked &= isComplete;
    }

    // The contacts whose keys are so new that they may not have checked them yet
    foreach (string label in client.MonitoredLabels)
    {
        TransparencyRequest request = client.CreateMonitorRequest(label).Value;
        isEverythingChecked &= askLog(request.Export()) is { IsSuccess: true } proof && Check(client.ProcessMonitorResponse(request, proof.Value), label, alarm).IsSuccess;
    }

    return isEverythingChecked;
}

static CryptoResult<T> Check<T>(CryptoResult<T> result, string label, Action<string> alarm)
{
    // Other errors have harmless reasons, for example when another part of the application has used the client in the meantime.
    if (result.ErrorCode == CryptoErrorCode.AuthenticationFailed)
    {
        alarm($"The log has not proven the key of {label}: {result.Error}");
    }

    return result;
}
```

An update without values asks for versions that the client does not know. The log refuses it when there are none.

After an alarm for a contact, search the contact again. Somebody could have changed an earlier answer on the way, and then the client does not monitor this contact any more, because it cannot know what was right.

Tell the user as well when `CheckLog` has returned `false` for some days: a log that does not answer any more could hide something.

## Seeing the same log

An operator could keep two logs, one with a wrong key only for Bob, and one for everybody else. In each of them all proofs are right. What shows the difference is that two users compare what they see:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static byte[]? UpdateAndExport(TransparencyClient client, Func<byte[], CryptoResult<byte[]>> askLog, Action<string> alarm)
{
    // Once a day. This is the same for all users, and does not reveal anything.
    TransparencyRequest request = client.CreateDistinguishedRequest().Value;
    if (askLog(request.Export()) is not { IsSuccess: true } answer)
    {
        return null;
    }

    if (client.ProcessDistinguishedResponse(request, answer.Value).ErrorCode == CryptoErrorCode.AuthenticationFailed)
    {
        alarm("The log does not continue what it has shown before.");
        return null;
    }

    return client.ExportDistinguishedHead();
}

static void Compare(TransparencyClient client, byte[] headOfAContact, Action<string> alarm)
{
    if (client.CompareDistinguishedHead(headOfAContact).ErrorCode == CryptoErrorCode.AuthenticationFailed)
    {
        alarm("The log shows this contact something else, or one of you was not online for a long time.");
    }
}
```

The operator must not be able to change what they compare. Send the result of `UpdateAndExport` from time to time inside of messages to contacts whose accounts were verified in another way, or a long time ago. **Without this, `ContactMonitoring` does not show that Bob sees the same log as everybody else.** In the other two modes, a third party makes it harder to keep two logs, as the table below says.

In the first days of a log, and when it doubles its size within hours, the recent entries change quickly. Then two users only have some in common when they have asked at about the same time.

## Without telling the server who talks to whom

A search tells the log for whom Bob is looking. Instead, Alice can send a credential with her first message, and Bob verifies it without any request:

- `log.CreateCredential("alice")` creates it for Alice.
- `client.VerifyCredential(credential, "alice")` returns it after the verification. Everybody can send a valid credential for the own name, or pass on the one of somebody else, so always say whom you expect. Only leave the name out when a stranger writes, and the `Label` of the credential is the only name. Bob needs the recent entries of the log for it, which he gets regularly with `CreateDistinguishedRequest`.
- `AsOf` says how old it is, and is certain when `IsConfirmed` is `true`. A key that was stolen and replaced since then still looks right for some days. `MaximumLifetime` in the options of the log limits that for everybody.
- When Alice has changed her key only recently, `IsConfirmed` is `false`. Look at `client.PendingCredentials` after every `CreateDistinguishedRequest`. When `ConfirmingPosition` has a value, ask **Alice** for the result of `log.CreateCredentialUpdate(credential, position)`, and pass it to `client.ConfirmCredential`. If Bob asked the log himself, it would learn who has written to him. When `IsContradicted` is `true`, or no confirmation arrives within about a week after `AsOf`, the log could have shown a wrong key: warn the user, and call `RemovePendingCredential`. Also call it when the user declines the contact. The client remembers these credentials, each with some kilobytes. For each version of a name it keeps the oldest and the newest one. When it has 1,000 of them, it accepts no other versions that are not confirmed.

## A third party

| Mode | Who runs the log | Who watches it | What users have to do |
| --- | --- | --- | --- |
| `ContactMonitoring` | you | only the users | monitor new keys of contacts, and compare what they see |
| `ThirdPartyAuditing` | you | a `TransparencyAuditor` of somebody else signs the log | search again when `RequiresAudit` is `true` |
| `ThirdPartyManagement` | somebody else | your `TransparencyServiceOperator` signs every key | compare what they see with you |

Owners monitor their names in every mode. Generate the keys of the third party first, and put the public key into `TransparencyLogOptions`. Both modes only help as long as the two parties do not work together.

With `ThirdPartyManagement`, the other party cannot add a key, but it could show an old one to some users. Preventing that is your task: run a `TransparencyClient` of your own on your server, give the users its `ExportDistinguishedHead`, and let them use `CompareDistinguishedHead`. Your server also sees all requests. It passes most of them on to the log, and updates in this way:

```csharp
using Lucinda.Abstractions;
using Lucinda.KeyTransparency;

static CryptoResult<byte[]> AnswerUpdate(TransparencyServiceOperator serviceOperator, TransparencyRequest request, Func<byte[], CryptoResult<byte[]>> askLog, Action<byte[]> store)
{
    // What was signed before has to be stored first, because nobody may get another value for the same version.
    if (serviceOperator.AuthorizePending(request.Label) is { IsSuccess: true } pending
        && (askLog(pending.Value) is not { IsSuccess: true } stored || serviceOperator.Confirm(pending.Value, stored.Value, store) is not { IsSuccess: true, Value: true }))
    {
        return CryptoResult<byte[]>.Failure("An earlier update is not complete.", CryptoErrorCode.General);
    }

    // The operator calls store before it signs anything.
    CryptoResult<byte[]> authorized = serviceOperator.Authorize(request, store);
    if (authorized.IsFailure)
    {
        return authorized;
    }

    // The log answers AnswerAuthorized(authorized).
    CryptoResult<byte[]> answer = askLog(authorized.Value);
    if (answer.ErrorCode == CryptoErrorCode.InvalidArgument)
    {
        // The log refuses it. This is normal when the user only asks for news. Otherwise it has lost versions, and has to skip them.
        authorized = serviceOperator.Authorize(request, store, skipLostVersions: true);
        answer = authorized.IsSuccess ? askLog(authorized.Value) : answer;
    }

    if (answer.IsSuccess)
    {
        serviceOperator.Confirm(authorized.Value, answer.Value, store);
    }

    return answer;
}
```

The user checks the answer, and sends the same request again when it contains a version of somebody else. `store` replaces the state in a database or a file. It must not return before the state is there, and when it throws, the old write must not arrive later, after a newer one: the service operator could then sign two values for one version after a restart. Only one server may use the key of the service operator, and the connection with the log has to be authenticated, for example with TLS on both sides.

With `ThirdPartyAuditing`, the connection between the log and the auditor has to be authenticated, for example with TLS on both sides. An update for the auditor has no signature, and somebody who changes one would make the auditor reject everything that follows. Users do not accept answers when the auditor is more than `MaximumAuditorLag` behind the newest entry. So the time between two entries and the delay of the auditor have to be shorter than that together.

## Size and speed

Measured with a log of 20,000 users and about 1,000 entries, on .NET 11:

| | P-256 | Ed25519 |
| --- | --- | --- |
| Answer to a search | about 2 KB | about 2.5 KB |
| A credential | 1.2 KB | 0.9 KB |
| The client verifies an answer | 1 to 2 ms | 7 ms |
| The log creates an answer | 1 ms | 4 ms |

The proofs grow with the logarithm of the number of users and entries. The values for Ed25519 are from a log with 3,000 users. What the client remembers has a few kilobytes, plus a few for each credential that is not confirmed yet.

## What it does not do

- **It does not show that everybody sees the same log**, unless users [compare it](#seeing-the-same-log) or a third party takes part.
- **It does not protect anybody by itself.** Somebody has to run the log, applications have to monitor it, and in the two modes with a third party somebody really independent has to take part.
- **It is not final.** The draft can change, and then a new version of this package will not understand old logs. There are no official test vectors. The functions of RFC 9381 are tested with the vectors of the RFC. The rest is tested with the example in the draft, with a dishonest log, and with a second implementation that was written from the draft alone: both agree about the content of the proofs for 100,000 random requests. Nobody has tried it with the software of somebody else.
- **It does not resist quantum computers, and its curves are at the end of their life.** Both suites of the draft use 256-bit curves, P-256 or Ed25519. NIST has deprecated them, and disallows them for new protection after 2027 ([timeline](https://csrc.nist.gov/projects/crypto-transitions/timelines)). A stronger suite needs a new version of the draft; this package does not invent one. Whoever breaks the curve can forge the signature of the log. Messages stay protected by the post-quantum keys of Lucinda, and safety numbers work independently of the log.
- **It does not replace safety numbers.** `SetProvenDevices` does not mark a contact as verified.
- **The log is for tests and small services.** It keeps everything in memory, answers one request at a time, and never deletes old entries. Values can have 64 KB.
- **It does not hide the labels from somebody who can measure the time of the server very precisely.** The verifiable random function uses the secret key with arithmetic of .NET and BouncyCastle, not of the operating system. Whoever learns this key can find out which names are in the log, but cannot change anything.
- **Anybody who can ask the log for a name learns whether it exists and how often it has changed.** The server has to decide who may ask.

## Where the draft leaves a choice

- Labels are text in UTF-8, with at most 255 bytes.
- The ten newest distinguished entries count as recent.
- A request begins with one byte for its type, and then follows the structure of the draft. The answers are exactly the structures of the draft.
- A contact that has found two versions of a label one after the other only monitors the newer one when its position is below the older one. The algorithm in section 8.2 would otherwise reject an honest log.
- An answer can contain at most 255 proofs and timestamps. So a client does not send a large monitoring map at once, but the older part first. An answer to an owner proves at most 30 distinguished entries, and the client asks again.
- An entry can only add 100 versions to a label, and skip 100 more. When the service operator and the log disagree about more versions, entries that only skip versions come first, for up to 1,000 versions with one request. Their `UpdateResponse` has neither values nor any `UpdateInfo`, and the client then asks again.
- The proof of an update leaves out distinguished entries (section 9.1). When the entry of a new version, or the one before it, is distinguished, the client does not know yet whether the version is as new as the log says. It does not send its monitoring map for these versions until the owner has checked that entry, and goes back to the time before when the log cannot prove it.
- Two credentials that cannot both be true are rejected, for example with two values for one version. A credential is also rejected when its newest entry is in the future, or when the times of its entries do not fit to the ones that the user knows. The draft does not demand that, but the size of a log in a credential can be invented.
- A proof omits lookups after an update (section 9.1, step 4) only when step 2 was carried out. An owner without a starting position does not check distinguished entries twice (section 8.2, step 2.4). The root of an empty prefix tree consists of zeros.
- The answer to a search for an old version can contain commitments to newer ones, which nothing proves. The client ignores them.
