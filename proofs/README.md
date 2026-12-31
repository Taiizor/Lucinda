# Formal models

These files describe parts of [the protocol](../docs/PROTOCOL.md) for [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05. They are about the design, not about the
C# code, and they treat the cryptographic functions as perfect.

| Model | Question |
|-------|----------|
| `handshake.pv` | Can somebody read the first messages of a session, or pretend to be one of the two users? |
| `devices.pv` | Can a server add a device to an account, or hide that one was removed? |
| `group.pv` | Can somebody outside of a group read a message or write one? |

Run them in this directory:

```sh
proverif -lib primitives.pvl -lib scenarios/network.pvl -lib handshake.pvl handshake.pv
proverif -lib primitives.pvl -lib scenarios/devices.pvl -lib devices.pvl devices.pv
proverif -lib primitives.pvl -lib scenarios/group.pvl group.pv
```

`network` can be replaced by `recorded`, `quantum`, `lattice` or `stolen`. The first line of each file in `scenarios` says what this attacker can do. A run of the handshake takes some minutes.

`check.sh` runs everything and compares the results with the files in `expected`. CI does that whenever something in this directory changes.

## Results

Queries that start with `not event` only check that the model gets this far. They have to be **false**. All other queries are true, with one exception: in the scenario
`quantum`, where the attacker has a quantum computer from the beginning, it can pretend to be the user who starts the session. PQXDH has the same limit, and
the protocol description lists it.

## What is missing

- The Triple Ratchet, and so everything after the first two messages of a session, is not covered. Only tests check it.
- The models do not show that the sender of a message stays hidden.
- In the handshake every bundle has a one-time pre-key.
- `devices.pv` and `group.pv` are only checked against one attacker each. For groups this is one outside of the group, not a malicious member.
