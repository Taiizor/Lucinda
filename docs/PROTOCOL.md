# Protocol of Lucinda 2.0

This document describes what goes over the wire and how keys are derived, so that others can review it. It follows these specifications:

- [PQXDH](https://signal.org/docs/specifications/pqxdh/), revision 3
- [Double Ratchet](https://signal.org/docs/specifications/doubleratchet/), revision 4: header encryption (section 4), Sparse Post-Quantum Ratchet
  (section 5) and Triple Ratchet (section 6)

Lucinda is not compatible with the Signal app. Nobody has audited the implementation or proven its deviations secure.

## Notation

`u16`, `u32` and `i64` are big-endian integers. `vec(x)` is `u32(length) || x`. `opt(x)` is `00`, or `01 || vec(x)`. `text(x)` is `vec` of UTF-8.
`HKDF(ikm, salt, info, n)` uses SHA-512, as do `H` and `HMAC`. `label(p)` is the ASCII text `Lucinda-2.0/<suite name>/SHA-512/<p>`. An empty salt means 64
zero bytes.

Every structure starts with `header = 02 || u16(suite)`. A structure of another suite is rejected.

| Suite | `u16` | Suite name | DH | KEM | Signatures |
|-------|-------|------------|----|-----|------------|
| `P384MLKem1024` | `0001` | `P384+ML-KEM-1024+ML-DSA-87` | ECDH P-384 | ML-KEM-1024 | ECDSA P-384 with SHA-384, ML-DSA-87 |
| `X25519MLKem768` | `0002` | `X25519+ML-KEM-768+ML-DSA-65` | X25519 | ML-KEM-768 | Ed25519, ML-DSA-65 |
| `ClassicalP384` | `8001` | `P384` | ECDH P-384 | none | ECDSA P-384 with SHA-384 |

P-384 public keys are compressed points (SEC 1, 49 bytes). `DH` with P-384 returns the SHA-384 hash of the x-coordinate, because .NET 6 and 7 cannot return the
coordinate itself. An all-zero result is rejected.

### Authenticated encryption

`Enc(key, label, plaintext, ad)` is AES-256-CBC with PKCS#7 padding and HMAC in encrypt-then-MAC composition, as the Double Ratchet specification recommends:

```
encKey (32) || macKey (64) = HKDF(key, empty, label, 96)
tag = HMAC(macKey, u64(length of ad) || ad || iv || ciphertext), first 32 bytes
output = iv (16, random) || ciphertext || tag
```

The specification derives the IV from the message key. Here it is random and sent along, which header encryption needs anyway.

### Signatures

A signature is the concatenation of the signatures of all algorithms of the suite over the same message. It is valid only when all of them are.

```
message = text("Lucinda-2.0 signature") || text(suite name) || text(purpose) || vec(data)
```

## Identities and pre-keys

An identity has a DH key and a separate signing key.

```
identity digest = H(text(label("identity")) || vec(DH key) || vec(H(signing key)))
pre-key signature data = vec(identity DH key) || i64(id) || vec(DH pre-key) || opt(KEM pre-key)
```

The purposes are `signed-pre-key` and `one-time-pre-key`. The signed pre-key includes the KEM key that PQXDH calls the last-resort key. A one-time pre-key
is a pair of a DH key and a KEM key. Signing one-time DH keys goes beyond PQXDH.

An ID is the creation time in whole seconds multiplied by 1000, or one more than the previous ID. It therefore keeps growing when the identity moves to a new device.

A signed pre-key is replaced after 7 days and kept for 30 more days.

## Handshake

Alice verifies all signatures of the bundle, generates the ephemeral key `EK` and encapsulates to the KEM key of the one-time pre-key, or of the signed pre-key
when there is none.

```
DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)   DH3 = DH(EK_A, SPK_B)   DH4 = DH(EK_A, OPK_B), if there is one

open part = i64(id of SPK_B) || i64(id of OPK_B or 0) || EK_A || KEM ciphertext

seal key = HKDF(FF * 32 || DH2 || DH3 || [DH4] || [SS], 00 * 64,
                text(label("sealed-identity-key")) || H(open part) || digest B, 32)
sealed identity = Enc(seal key, label("sealed-identity"),
                      IK_A || H(signing key of A) || opt(sender certificate) || zeros up to a multiple of 160 bytes, open part)

AD = H(text(label("associated-data")) || vec(digest A) || vec(digest B)
       || i64(id of SPK_B) || vec(SPK_B) || i64(id of OPK_B or 0) || opt(OPK_B) || opt(KEM key)
       || vec(EK_A) || opt(KEM ciphertext) || vec(sealed identity))

RK_ec || RK_pq || HK_A || NHK_B = HKDF(FF * 32 || DH1 || DH2 || DH3 || [DH4] || [SS], 00 * 64,
                                       text(label("handshake")) || AD, 128)
```

PQXDH sets `AD = IK_A || IK_B`, plus the KEM key where necessary. Hashing the transcript covers this and all other public values.

**Difference:** in PQXDH Alice sends her identity key in the clear. Here only Bob can read it. Everything that the seal key depends on is available to him before he
knows who Alice is. The key contains the KEM secret, so the identity also stays hidden from an attacker who gets a quantum computer later.

Alice puts this in front of all her messages until Bob answers:

```
handshake = open part || vec(sealed identity)
```

Bob stores nothing and deletes no key until the first message has been decrypted. Then he deletes the one-time pre-key. A handshake without one is remembered until
the signed pre-key is deleted, so it cannot be replayed even after the session was deleted. An unknown or used pre-key is an error.

Bob trusts the first identity that uses a name. Another identity under the same name is rejected until the application accepts it.

The handshake proves that both sides have the private keys of their identities. It does not prove which names they have: Mallory can hand out the public keys of Bob as her own, and
then Alice takes Bob for Mallory. This is called identity misbinding, and PQXDH leaves it to the application as well. Name claims and the binding of accounts below prevent it.

### Safety numbers

Two users compare a number with 60 digits. Each half belongs to one of them, and the smaller one comes first as text:

```
h0   = H("Lucinda-2.0 safety number" || digest)
hN   = H(hN-1 || digest), 5200 times
half = for each of the first six groups of 5 bytes of the last hash: the number modulo 100000 with five digits
```

The digest is the one of the identity, or of the account when the users have several devices. The number contains no names: the safety number of Signal also depends on an identifier of each
user. So it shows that the keys are right, but each user has to know with whom the comparison takes place.

### Name claims

A user signs the own name with the signing key of the identity, or of the account:

```
claim       = header || 0a || text(user) || i64(time in seconds) || vec(signature)
signed data = header || 0a || text(user) || i64(time in seconds) || identity digest or account digest
```

The signature has the purpose `name-claim`. The user uploads the claim once, and it does not expire. A server needs it before it issues a certificate or publishes the keys of a user
under the name, so Mallory cannot upload the public keys of Bob under hers. Contacts can verify it as well.

### Sender certificates

A server can state that an identity belongs to a user. The certificate only travels inside the sealed identity.

```
certificate = header || 05 || text(user) || identity digest || i64(start of the device list, or 0) || i64(version of the device list, or 0)
              || i64(end of validity in seconds) || vec(signature)
```

The signature has the purpose `sender-certificate` and covers everything before it. Bob uses the name when the signature is from a server that he trusts, the
digest is the one of `IK_A`, and the certificate is still valid. A name that Bob uses for the identity already goes first.

A certificate is a hint for unknown senders, and not a proof against the server itself. When Bob knows another identity under the name, he refuses the message, whatever the certificate says. And nothing
is accepted outside of an authenticated session, not even a notice about an error. When one of the two is missing, a server can write in the name of a contact, as in the
[attack on the Android application of Signal](https://www.usenix.org/conference/usenixsecurity26/presentation/truong) from 2026.

## Triple Ratchet

Two ratchets produce one key per message each:

```
message key = HKDF(key of the elliptic ratchet, key of the post-quantum ratchet, label("hybrid-message-key"), 32)
```

### Elliptic ratchet

This is the Double Ratchet with header encryption. `HK_A` and `NHK_B` are the two shared header keys. The signed pre-key is the first ratchet key of Bob.

```
RK || CK || NHK = HKDF(DH output, RK, label("elliptic-root"), 96)
message key = HMAC(CK, 01), first 32 bytes      CK = HMAC(CK, 02), first 32 bytes
```

### Post-quantum ratchet

This is the Sparse Post-Quantum Ratchet with the deletion of old chains from section 5.7.

```
start:   RK || CK(A to B) || CK(B to A) = HKDF(RK_pq, empty, label("post-quantum-start"), 96)
epoch:   RK || CK(A to B) || CK(B to A) = HKDF(epoch key, RK, label("post-quantum-root"), 96)
message: CK || message key = HKDF(CK, empty, text(label("post-quantum-chain")) || u32(n), 64)
```

**Difference:** Signal gets the epoch keys from ML-KEM Braid, which splits the encapsulation into two steps, so that the key and the first part of the ciphertext can
be under way at the same time. The ML-KEM functions of .NET and OpenSSL do not offer that. Lucinda uses the same alternating roles and also sends small chunks,
but one value after the other:

1. In odd epochs Alice provides an encapsulation key, in even ones Bob does. Each message in the epoch before contains one chunk of it.
2. When enough chunks have arrived, the other side encapsulates. It has the new epoch key now, but goes on sending in the old epoch. Each message contains one chunk of
   the ciphertext.
3. When enough chunks of it have arrived, the first side decapsulates and sends in the new epoch. This shows the other side that it can do the same. Then the
   roles change.

```
epoch key = HKDF(KEM secret, empty, text(label("post-quantum-epoch")) || u32(epoch) || H(KEM key) || H(ciphertext), 32)
```

A chunk has 112 bytes with ML-KEM-1024 and 72 bytes with ML-KEM-768. An exchange takes 14 + 14 or 17 + 16 messages of the two sides, whatever gets lost in between
only adds to it. The chunks come from a systematic Reed-Solomon code over GF(2^16) with the polynomial x^16 + x^12 + x^3 + x + 1, as the ML-KEM Braid
specification recommends: the big-endian two-byte symbols at the same place in the chunks are the values of one polynomial at the numbers of the chunks. The first chunks
are the value itself, filled up with zeros.

The exchange has no authentication of its own. It is part of the encrypted header, and a state change is only kept when the whole message is authentic. An
encapsulation key is checked when its last chunk arrives.

### Messages

```
elliptic part     = DH ratchet key || u32(PN) || u32(N)
post-quantum part = u32(epoch) || u32(PN) || u32(N) || u8(kind) || u16(number of the chunk) || chunk      (not in the classical suite)
encrypted header  = Enc(HK, label("header"), elliptic part || post-quantum part, AD)
content           = u8(kind of content) || i64(send time) || vec(data) || zeros up to a multiple of 160 bytes
body              = Enc(message key, label("message"), content, AD || encrypted header)

message = header || 01 || handshake || vec(encrypted header) || body        until the peer answers
message = header || 02 || vec(encrypted header) || body                     afterwards
```

The kind of a chunk is `00` for none, `01` for a key and `02` for a ciphertext. A message without one contains zeros instead, so all messages of a session have the same
size, apart from the steps of the content. Nobody sees when keys are exchanged.

The kind of content is `01` for data of the application, `02` for a sender key and `03` for a message between devices of accounts. A receiver does not accept a kind that it does not expect.

The send time is in milliseconds, and later than that of every earlier message to the same peer.

### Finding the sender

A message does not name its sender. A recipient who does not learn it from the transport tries the header keys of all sessions. This costs some microseconds per
session. The sender of a first message is in the sealed identity.

The messages that Alice sends before Bob answers repeat the handshake, so an observer sees that they belong together. The server also learns which
pre-keys a message refers to. It should therefore hand out bundles without asking who wants them.

### Several sessions

Both sides may start a session at the same time, or start a new one while messages of the old one are under way. So several sessions with a peer are kept. A message goes to the session that the peer used for its
latest message, or to a new session that the local user started since then. The latest message is the one with the latest send time, not the one that arrived last. This compares only times from the clock of the peer with each
other. A delayed message cannot bring back an old session, and the clocks of the two sides do not have to agree. When the latest known time is more than an hour in the future and the time of a new message is not, the peer has corrected its clock, and the new message counts as the latest. When the clock of a user was ahead by less, and the user
then corrects it and starts again without the old state, the peer may use the old session until the clock has caught up, which takes at most an hour.

### Receiving

A receiver works on a copy of the state and keeps it only when everything is authentic. All encrypted headers have the same size, and any other
size is rejected before keys are tried. Up to 25,000 messages may be missing in a row, as in the library of Signal. Their keys are kept for 30 days, and at most the newest 2000 per ratchet.

## Groups

Each member has a chain key and a signing key pair for each sender key.

```
sender key = header || 04 || text(group) || text(sender) || u32(key ID) || i64(generation)
             || u8(number of replaced keys) || (u32(key ID) || u32(messages)) for each
             || u32(N) || vec(header key) || vec(chain key) || u8(1 for hybrid signatures) || vec(public signing key)

encrypted header = Enc(header key, label("group-header"), u32(N), empty)
signed data      = text(group) || text(sender) || u32(key ID) || u32(N) || content
body             = Enc(message key, label("group-message"), signature || content, encrypted header)
message          = header || 03 || encrypted header || body
```

The chain works like the sending chain of the elliptic ratchet. The signature with the purpose `group-message` covers the signed data. Without hybrid signatures the suite
name in the signed message is `<suite name>/classical-signature`.

A message names neither its group nor its sender. A receiver tries the header keys of all members. The signature is encrypted, because the public key of the signer can be
computed from an ECDSA signature, which would link the messages of a member. The header key stays the same as long as the sender key.

A receiver verifies the signature, moves its chain forward and deletes used keys. Sender keys are only accepted from members, which the application adds and removes.

A new sender key names the last two keys that it replaces, and how many messages were sent with each. A receiver keeps these for late messages for 30 days, and rejects higher message numbers.
So a thief cannot continue a stolen sender key after its replacement. What remains are the messages that a receiver has not got yet: for 30 days, the thief can read them, and forge them for this
receiver. (Whoever also controls the conversation through which sender keys are sent can block later ones for up to a day.) The generation is the creation time in milliseconds, or one more than that
of the previous key. It keeps the order when sender keys arrive in another order. One that is more than a day in the future is rejected. A sender key that is sent again never moves a chain back.

Groups have forward secrecy. They recover from a compromise only through new sender keys, which are required after 7 days, after 1000 messages, and when a member is removed. This is the same
as with Signal. Group messages are signed, so in contrast to conversations they are not deniable.

## Accounts with several devices

Every device has an identity as described above, and every two devices have a session. An account has a hybrid signing key, which signs the list of its devices.

```
account digest = H(text(label("account")) || vec(account key))
device list    = header || 06 || vec(account key) || i64(version) || i64(start)
                 || u16(number of devices) || identity digest for each
                 || u16(number of removed devices) || first 32 bytes of the identity digest for each || vec(signature)
device ID      = u32 in the first 4 bytes of the identity digest, or 1 when it is 0
```

The signature has the purpose `device-list` and covers everything before it. The version is the time of the change in milliseconds, or one more than the version of the newest list that the device
knows. The start is the version of the first list of the account. Contacts compare safety numbers of accounts instead of devices.

Several devices can have the account key and change the list without knowing of each other, and a server can hide lists. So there can be several valid lists. Everybody computes the devices from all lists
that they know. The result only depends on the lists, and not on the order in which they arrive, or on what happened before:

- A list is newer when its start is higher, or its version when the start is the same, or its hash when both are the same.
- The devices are the ones in all lists with the highest start, without those that any list names as removed. So a removed device does not come back. To join the account again, it needs a new identity.
  All lists together can have more than 100 devices. Then only the first 100 count, in the order of the lists, until one of them is removed.
- Lists that say nothing that the newer ones do not say as well are forgotten. At most eight are kept.
- A device with the account key that knows several lists signs a new one that says the same as all of them together. Then the others can be forgotten.
- When an account is restored from a backup, its next list has a new start, which is its version. So earlier lists cannot add devices any more that the restoring device does not know. They can still
  remove some. A device that somebody has added at the same time, without knowing of the new start, needs another link.
- A list can name 256 removed devices. When there are more, the next list has a new start as well, and only names the last 128. So two devices can do this without knowing of each other, and no removed
  device comes back, as long as neither of them has missed more than 128 removals.

**Limit:** a removal in a list from before a new start is forgotten when no newer list contains the device. An account can be restored twice from different old lists, and the user can keep a device the
second time that was removed in between. Then those who have forgotten the removal accept the device, until somebody who still knows it writes to them.

The ID of a device follows from its identity, because two devices that count IDs up independently would give out the same one twice.

**Difference:** Signal shares the identity key between the devices of an account. Whoever gets this key can add a device
([analysis](https://eprint.iacr.org/2021/626)). Here only the devices that have the key of the account can do that, by default the first one.

Devices send each other messages with the kind of content `03`:

```
content data = binding || state ID of the recipient || lists of the sender || lists of the recipient
               || u8(type) || [recipient of a copy] || vec(data)
lists        = u8(0 to 8) || vec(device list) for each
state ID     = first 16 bytes of H(list ID of the newest list || list ID of the next one || ...)
list ID      = first 16 bytes of H(device list without its signature)
binding      = first 32 bytes of H(text(label("account-binding")) || account digest of the sender || account digest of the recipient)
recipient of a copy = 00, or 01 || text(name) || account digest || u8(verified)        (only with type 02)
```

The binding ties every message to both accounts. The sessions alone only tie it to two identities, and an account can list the identity of a device of somebody else, because identities are
public. Without the binding Mallory could forward a message that Alice has sent to her to Bob, who would take it for one to him. And a message of Bob could belong to two accounts that
Alice knows. A recipient rejects a message whose binding does not consist of the account that it has found for the session, and the own one. When a first message has no device list, the binding tells
which known account has sent it.

The type is `01` for data, `02` for a copy to another device of the sender, and `03` for a sender key.

The state ID tells the recipient which of its device lists the sender knows. The lists of the sender are part of every message to a device until this device has shown with the state ID that it knows the
same. So a contact learns that a device was removed from the first message of any other device, even when the server does not tell. And when the lists in a message show that the sender knows something
else about its own account, the answer contains the lists that the recipient of the message knows. This repeats until both know the same. So the server cannot hide from a device what has changed in its
own account either, as long as it delivers messages between the device and a contact who knows it. The lists in a message count even when the rest is refused, because they are signed.

A recipient rejects messages from devices that do not belong to the account according to these rules, and deletes its sessions with them.

A copy tells whether the user has compared the safety number on the sending device. The recipient takes that over, but only as long as the sending device belongs to the account. A thief could have used
it before the user removed it. For the same reason a device forgets the name of a contact that it only knows from a copy of such a device. It keeps the session, and the user or the server has to
confirm the name again.

A bundle is only used when its identity is the one in the signed list. A server can therefore replace neither devices nor bundles, except for the account key at the first contact, which
the safety number protects.

**Limit:** whoever has the key of the account is the account. When a device with this key is stolen and unlocked, the user can remove it from the list, but the thief can sign a newer list. Only a new
account helps then, and the contacts have to compare the safety number again. Devices without the key do not have this problem.

Sender keys belong to devices. The participant ID is `<first 16 bytes of the account digest in hexadecimal>-<device ID>`.

A server can certify an account instead of an identity. Then the digest in the certificate is the one of the account, and the certificate contains the start and the version of the device list that the
server knew. A recipient who does not know the account does not accept an older list, and has to get the one of the server: a removed device could otherwise introduce itself to new people with the last
list that contains it, and with a certificate that it got from a message of another device.

### Adding a device

The new device shows a QR code with its identity and a random secret, and another device with the account key reads it:

```
request  = header || 07 || IK || H(signing key) || secret (32)
response = header || 08 || Enc(HKDF(secret, empty, label("device-link-key"), 32), label("device-link"),
                               vec(own account) || opt(private account key) || u32(number) || vec(contact) for each, identity digest)
contact  = header || text(name) || account digest || lists || u8(verified)
           || opt(identity digest of the own device that reported the comparison) || opt(identity digest of the own device that reported the account)
           || opt(device list of another account with the name) || u8(1 when the devices have changed, and the application may not know it)
           || u32(number) || (u32(device ID) || state ID that it knows || u8(1 when it needs lists)) for each
```

The own account has the same form as a contact, with an empty name.

The secret never goes through the server. It proves to the new device that the response comes from the device that has read the code, so nobody can add it to a wrong account.

### Backups

```
backup  = header || 09 || protection || Enc(HKDF(secret, empty, label("backup-key"), 32), label("backup"), content, everything before)
protection = 01                                              the secret is a random recovery key with 32 bytes
           | 02 || vec(salt) || u32(iterations)              the secret is PBKDF2-HMAC-SHA-256 of the password, with at least 600,000 iterations
content = i64(time in milliseconds) || vec(own account) || opt(private account key) || u32(number) || vec(contact) for each || vec(data of the application)
```

The recovery key is written in Crockford's Base32 with a checksum: the first three bytes of `H(text("Lucinda-2.0/recovery-key") || key)` follow the key.

A backup contains no sessions, because an old session would use its keys again. The device that restores it uses the lists from the backup and from the server, and signs a list with a new start. This
removes all devices that the user does not confirm. So a server that gives an old list cannot bring back a device that was removed since then, or one that was added after the backup.

**Limit:** this needs a clock that is right. Somebody can restore the same backup a second time, while the server hides the first time and the clock is behind it. Then the lists from after the first time
count more, so the device that was just restored does not belong to the account. And whoever only knows an early one of these lists still accepts a device that a later one has removed. The restored device
reports that it was removed as soon as it gets one of these lists. Restoring the backup again with the newest one solves it.

## Encryption without sessions

```
sealed = header || u8(32 or 33) || ephemeral DH key || KEM ciphertext
key    = HKDF(DH output || KEM secret, empty, text(label("sealed-message-key")) || H(sealed) || H(recipient key), 32)
output = sealed || Enc(key, label("sealed-message"), plaintext, vec(sealed) || vec(associated data))
```

With type 33 the plaintext is `signature || data`. The signature with the purpose `signed-encrypted-message` covers
`vec(signing key) || vec(recipient key) || vec(associated data) || vec(data)`.

### Files and streams

Data of any size is encrypted in chunks of 65536 bytes, of which the last one is shorter or equal. This is the STREAM construction
([Hoang, Reyhanitabar, Rogaway, Vizár 2015](https://eprint.iacr.org/2015/189)) with the encryption from above instead of an AEAD with nonces.

```
stream header = 02 || 0000 || u8(34) || salt (32, random)
stream key    = HKDF(key, salt, "Lucinda-2.0/stream-key", 32)
chunk i       = Enc(stream key, "Lucinda-2.0/stream", plaintext i, H(vec(stream header) || vec(associated data)) || i64(i) || u8(1 for the last chunk, otherwise 0))
stream        = stream header || chunk 0 || chunk 1 || ...
```

No algorithm of a suite is used, so the suite is `0000`. Empty data has one empty chunk. For a recipient the key is random and goes first:

```
output = vec(sealed key) || stream with the sealed key as associated data
```

The sealed key is a message as above with type 35, the key as its plaintext, and the associated data of the caller.

## Key transparency

The package `Lucinda.KeyTransparency` follows [draft-ietf-keytrans-protocol-06](https://datatracker.ietf.org/doc/draft-ietf-keytrans-protocol/06/), and not a format of Lucinda. Its
[README](../src/Lucinda.KeyTransparency/README.md) lists the choices that the draft leaves to the implementation. Three things connect it with the protocol above:

- The label is the name of the user in UTF-8.
- The value is the byte 1, and then the 64 bytes of the account digest, `H(text(label("account")) || vec(account key))`. Safety numbers are computed from the same hash, so that the
  log and a safety number always speak of the same account.
- Before a client uses the value, it verifies the name claim of the account for the label. Everybody can publish the value of somebody else under an own label.

Nothing in the messages depends on the log. Its signatures and verifiable random functions are not post-quantum: somebody with a quantum computer could present another log to a user, but not
read messages between accounts that know each other already.

## Security properties and limits

| Property | Classical attacker | Quantum attacker |
|----------|--------------------|------------------|
| Confidentiality of recorded messages | Yes | Yes |
| Forward secrecy | Per message | Per message |
| Recovery after a compromise, when the attacker only listens afterwards | One round trip | At most two post-quantum exchanges (56 round trips, or 66 with ML-KEM-768) |
| The transport does not learn the sender | Yes | Yes |
| Bob is authenticated to Alice (signatures) | Yes | Yes |
| Alice is authenticated to Bob (DH1) | Yes | **No**, as in PQXDH |
| Sender of a group message | Yes | Yes, with hybrid signatures |

- An attacker with a quantum computer who is active during the handshake could pretend to be Alice. A signature would prevent this, but would take away the deniability of conversations.
- The transport still sees the recipient, the time and the size of a message, and the network address of the sender. When a user has several devices, it sees their copies at the same moment, and
  a message is larger while the recipient does not have the latest device list yet. Both can show who has sent it. An anonymous sender can also send a lot of messages. A server can demand a
  token that the recipient gives to its contacts in an encrypted message, and store only the hash of the token.
- Whoever has an old copy of the storage and of the storage key can read what the keys in it could read. The copy contains the identity key as well. With it a thief can start new sessions in the
  name of the user until the user has a new identity, or the device is removed from the account. The ratchet does not help against that, and neither does the one of Signal.
- In the browser P-384 and AES come from BouncyCastle, because .NET has none there. BouncyCastle does not promise that their running time is independent of
  the keys. Lucinda uses a multiplication with a fixed sequence of steps for ECDH, but the arithmetic below it and the tables of AES may still leak through
  timing. On all other platforms both come from the operating system.
- .NET may copy memory. Lucinda clears keys that it no longer needs, but cannot guarantee that no copy remains.

## Stability

Version 2.0 fixes this format. The files in [`tests/Lucinda.Tests/Formats`](../tests/Lucinda.Tests/Formats) contain sessions, groups, accounts, keys and messages of
2.0 for each suite, and every later version has to continue them. A change that breaks this needs a new version number in the header, and must still read the old one.

## Storage

Every record is `Enc(storage key, "Lucinda-2.0/storage", data, name of the record)`. The names contain an HMAC of the peer name instead of the name itself. An encrypted index lists all records, so a wrong
key and a deleted record are noticed when the storage is opened. It is not noticed when the index, a single record or the whole storage was replaced by an older copy. Somebody who can write to the storage,
but does not know the storage key, can therefore bring back an old session. Its messages then fail, or keys are used again.

Another record contains a random value of the instance that opened the storage last. It is compared before and after every change, so an earlier instance fails instead of using the same
keys again. This finds mistakes, but is no lock: a write of the earlier instance that has passed the first check can still arrive later. Only one instance may run at a time.

The session is written before the pre-key is marked as used. When the application crashes in between, the next start completes the change.
