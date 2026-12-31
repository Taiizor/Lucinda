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
- [ ] Groups (GroupSession)
- [ ] Encryption without sessions (EndToEndEncryption)
- [ ] Lucinda.BouncyCastle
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

Following a standard is not the same as a certification. Lucinda is not a FIPS 140 validated module, and it has not been audited independently.

## Acknowledgments

We would like to thank the following individuals for responsibly disclosing security issues:

*No security issues have been reported yet.*

---

Thank you for helping keep Lucinda and its users safe!