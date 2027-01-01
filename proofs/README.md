# Formal models

These files describe parts of [the protocol](../docs/PROTOCOL.md) for [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. They are about the design, not about the
C# code, and they treat the cryptographic functions as perfect.

| Model | Question |
|-------|----------|
| `handshake.pv` | Can somebody read the first messages of a session, or pretend to be one of the two users? |
| `devices.pv` | Can a server add a device to an account, or hide that one was removed? |
| `accounts.pv` | Can a contact write the identity of somebody else into the own device list, and make others take a message for one of another account? |
| `group.pv` | Can somebody outside of a group read a message or write one? |

Run them in this directory:

```sh
proverif -lib primitives.pvl -lib scenarios/network.pvl -lib handshake.pvl handshake.pv
proverif -lib primitives.pvl -lib scenarios/devices.pvl -lib devices.pvl devices.pv
proverif -lib primitives.pvl -lib scenarios/bound.pvl accounts.pv
proverif -lib primitives.pvl -lib scenarios/group.pvl group.pv
```

`network` can be replaced by `recorded`, `quantum`, `lattice` or `stolen`. The first line of each file in `scenarios` says what this attacker can do. A run of the handshake takes some minutes.

`check.sh` runs everything and compares the results with the files in `expected`. CI does that whenever something in this directory changes.

## Results

Queries that start with `not event` only check that the model gets this far. They have to be **false**. All other queries are true, with one exception: in the scenario
`quantum`, where the attacker has a quantum computer from the beginning, it can pretend to be the user who starts the session. PQXDH has the same limit, and
the protocol description lists it.

`accounts.pv` also runs with the scenario `unbound`, in which messages do not contain the hash of both accounts. Its first query is false there. So the model finds the attack that this hash prevents.

## What is missing

- The Triple Ratchet, and so everything after the first two messages of a session, is not covered. Only tests check it.
- The models do not show that the sender of a message stays hidden.
- In the handshake every bundle has a one-time pre-key.
- `devices.pv`, `accounts.pv` and `group.pv` are only checked against one attacker each. For groups this is one outside of the group, not a malicious member.
- In `devices.pv` only the phone has the key of the account, and it removes one device. The rules for several devices that change the list without knowing of each other are not covered. Simulations with
  random changes, restored backups, wrong clocks and full disks check that everybody agrees on the devices in the end
  ([ContactTests](../tests/Lucinda.Tests/Messaging/ContactTests.cs), [ManagerSimulationTests](../tests/Lucinda.Tests/Messaging/ManagerSimulationTests.cs)).
- In `group.pv` the members get the sender key over a channel that nobody can read. `handshake.pv` and `accounts.pv` are about these channels.
- `accounts.pv` gives every honest account one device, and the keys of the sessions come from nowhere. `handshake.pv` shows that only the two devices know them.
