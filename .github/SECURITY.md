# Security Policy

## Supported Versions

The following versions of Lucinda are currently supported with security updates:

| Version | Supported          |
| ------- | ------------------ |
| 2.x.x   | :white_check_mark: |
| 1.x.x   | :x: Please [upgrade](../docs/MIGRATION-2.0.md) |

## Supported Platforms

Security updates are provided for all supported target frameworks:

| Platform | Version | Status |
|----------|---------|--------|
| .NET | 11.0 | :white_check_mark: Supported |
| .NET | 10.0 | :white_check_mark: Supported |
| .NET | 9.0 | :white_check_mark: Supported by Lucinda, but no longer by Microsoft |
| .NET | 8.0 | :white_check_mark: Supported by Lucinda, but no longer by Microsoft |
| .NET | 7.0 | :white_check_mark: Supported by Lucinda, but no longer by Microsoft |
| .NET | 6.0 | :white_check_mark: Supported by Lucinda, but no longer by Microsoft |
| Browser (WebAssembly) | .NET 8.0 to 11.0 | :white_check_mark: Supported with `Lucinda.BouncyCastle` |
| .NET Standard | 2.1 | :white_check_mark: Supported |
| .NET Standard | 2.0 | :white_check_mark: Supported |
| .NET Framework | 4.8.1 | :white_check_mark: Supported |
| .NET Framework | 4.8 | :white_check_mark: Supported |

## Threat Model

This is what Lucinda protects against, when an application uses `SecureMessaging` or `AccountMessaging` with a hybrid cipher suite. [The protocol document](../docs/PROTOCOL.md) explains why, and [the proofs](../proofs) say
which parts are proven formally. A report about anything in the second column is a vulnerability.

| Who | Must not be able to | Can |
|-----|---------------------|-----|
| Somebody on the network | Read or change messages, or see in them who sent them | See addresses, times and approximate sizes, and block messages |
| The server that delivers messages | The same. It also cannot add a device to an account, or replace the keys of a device | See the recipient. Hold messages back. Give a **wrong account at the first contact**, unless users compare safety numbers or use `Lucinda.KeyTransparency`. Hide for some time that a device was removed. Publish the keys of one user under the name of another, unless contacts verify the `NameClaim` |
| A contact, or a member of a group | Read other conversations, write in the name of others, pass on a message as if it had been written to somebody else, or read a group after the key was replaced | Keep and forward what they have received. Prove to nobody else who has written a message in a conversation between two |
| Somebody who has copied a device once | Read messages whose keys were deleted before. Follow a conversation by only listening after both sides have written again. Come back after the device was removed, when it did not have the key of the account | Read what the device had stored. Start new conversations in its name, and so get answers that were meant for it, until the device is removed or has a new identity |
| Somebody who has copied a device with the key of the account (the first one, and those that were added with `canManageDevices`), or who has opened a backup | Read messages whose keys were deleted before | Everything that the user can do: add devices, and take the account back after the device was removed. **Only a new account helps** |
| Somebody who has recorded everything and gets a quantum computer later | Read conversations, groups, files and backups | Read data of `ClassicalP384`, and of the classical building blocks |
| Somebody with a quantum computer during the first message | Read it, or pretend to be the recipient | Pretend to be the sender, as in PQXDH |
| Somebody who has an encrypted backup | Open it without the recovery key | Guess a weak password |

Lucinda cannot protect against:

- malware on a device, or somebody who uses the unlocked application;
- an application that ignores errors, logs keys, or restores an old copy of the session storage;
- somebody who can change the files of the session storage without knowing its key, and puts back an older record. Messages then fail, keys are used again, or a deleted contact, an old comparison of a safety number or a removed device counts again;
- two instances that use the same session storage at the same time. Lucinda notices most of these cases, but it is no lock;
- a web server that delivers changed code to a browser;
- somebody who measures the running time of BouncyCastle or of .NET code very precisely, where the operating system does not do the work: in browsers, and for the verifiable random function of a key transparency log;
- an operator of a key transparency log who shows different histories to users, unless they compare them or a third party takes part;
- a flood of messages or sessions. The server has to limit them.

## Reporting a Vulnerability

We take security vulnerabilities in Lucinda seriously. If you discover a security issue, please report it responsibly.

### How to Report

**Please DO NOT report security vulnerabilities through public GitHub issues.**

Instead, please report them using one of these methods:

1. **GitHub Security Advisory (Preferred)**
   - Go to the [Security tab](https://github.com/Taiizor/Lucinda/security)
   - Click "Report a vulnerability"
   - Fill out the security advisory form

2. **Private Disclosure**
   - If the above option is not available, please contact the maintainers directly through GitHub

### What to Include

When reporting a vulnerability, please include:

- **Description**: A clear description of the vulnerability
- **Impact**: What an attacker could potentially achieve
- **Affected Component**: Which part of Lucinda is affected (e.g., AES-GCM, RSA, ECDH, etc.)
- **Affected Versions**: Which versions are affected
- **Reproduction Steps**: Detailed steps to reproduce the issue
- **Proof of Concept**: If possible, include a minimal code sample demonstrating the vulnerability
- **Suggested Fix**: If you have ideas on how to fix the issue

### Example Report Format

```markdown
## Summary
[Brief description of the vulnerability]

## Affected Component
- [ ] Conversations (SecureMessaging)
- [ ] Accounts, devices and backups (AccountMessaging)
- [ ] Groups (GroupSession)
- [ ] Encryption without sessions (EndToEndEncryption)
- [ ] Files and streams (StreamEncryption)
- [ ] Lucinda.BouncyCastle
- [ ] Lucinda.KeyTransparency
- [ ] Lucinda.Storage.Sqlite or Lucinda.Storage.Browser
- [ ] Symmetric Encryption (AES-GCM/AES-CBC)
- [ ] Asymmetric Encryption (RSA)
- [ ] Hybrid Encryption (RSA+AES)
- [ ] Key Derivation (PBKDF2/HKDF)
- [ ] Key Exchange (ECDH)
- [ ] Digital Signatures (ECDSA/RSA-PSS)
- [ ] Key Storage
- [ ] Other: [specify]

## Affected Versions
[e.g., All versions, 2.0.0 - 2.0.3, etc.]

## Impact
[What can an attacker do with this vulnerability?]

## Steps to Reproduce
1. [First step]
2. [Second step]
3. [...]

## Proof of Concept
`csharp
// Code demonstrating the vulnerability
`

## Suggested Fix
[If applicable]
```

### Response Timeline

- **Initial Response**: Within 48 hours of report submission
- **Status Update**: Within 7 days with an assessment of the vulnerability
- **Resolution Timeline**: Depends on severity
  - Critical: Within 7 days
  - High: Within 14 days
  - Medium: Within 30 days
  - Low: Within 90 days

### After Reporting

1. You will receive an acknowledgment of your report within 48 hours
2. We will investigate and validate the vulnerability
3. We will work on a fix and coordinate disclosure timing with you
4. Once fixed, we will publicly acknowledge your contribution (unless you prefer to remain anonymous)

## Security Best Practices

When using Lucinda, please follow these security best practices:

### Key Management
- Never hardcode private keys or secrets in source code
- Use secure key storage mechanisms
- Rotate keys periodically
- Use separate keys for different purposes (encryption vs. signing)

### Algorithm Selection
- Use a hybrid cipher suite. `ClassicalP384` does not protect against attackers who record data now and decrypt it with a quantum computer later
- Use AES-GCM, or AES-CBC with HMAC. AES-CBC alone does not detect changes
- Use P-384 or P-521. NIST has deprecated P-256 and disallows it for new protection after 2027
- Use RSA only when another system needs it, with at least 3072 bits
- Use PBKDF2 with at least 600,000 iterations for password-based key derivation

### Conversations
- Let users compare safety numbers, and show them when an identity has changed
- Demand a `NameClaim` when a user registers, and verify it before you certify or publish the keys
- Give the key of the account only to devices that are well protected
- Give every contact its own pre-key bundle
- Keep the storage key in the key store of the operating system, and never restore old copies of the session storage

### Implementation
- Always validate `CryptoResult<T>.IsSuccess` before using values
- Use `using` statements or call `Dispose()` to ensure keys are cleared from memory
- Never log or expose plaintext keys or sensitive data
- Validate all inputs before passing to cryptographic functions

### Dependencies
- Keep Lucinda updated to the latest version
- Monitor security advisories for this library
- Use package vulnerability scanning in your CI/CD pipeline

## Cryptographic Standards

Lucinda follows these specifications. [The protocol document](../docs/PROTOCOL.md) lists the differences.

- **PQXDH** and **Double Ratchet** (with header encryption, Sparse Post-Quantum Ratchet and Triple Ratchet): the specifications of Signal
- **FIPS 203**: ML-KEM
- **FIPS 204**: ML-DSA
- **FIPS 186-5**: ECDSA, EdDSA and RSA signatures
- **NIST SP 800-38D**: AES-GCM
- **NIST SP 800-132**: PBKDF2
- **RFC 5869**: HKDF
- **RFC 7748** and **RFC 8032**: X25519 and Ed25519
- **RFC 9381** and **draft-ietf-keytrans-protocol-06**: verifiable random functions and key transparency, in `Lucinda.KeyTransparency`

Following a standard is not the same as a certification. Lucinda is not a FIPS 140 validated module, and it has not been audited independently.

## Acknowledgments

We would like to thank the following individuals for responsibly disclosing security issues:

*No security issues have been reported yet.*

---

Thank you for helping keep Lucinda and its users safe!