# Internal security review: GHSA-jfwf-q2g3-7xcp

> **Do not publish this review before the fix is released and the advisory is public.**

## Finding

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | MEDIUM (advisory: Low) | `src/Encrypter.php` | 70–82 | `decrypt()` unrestrictedly unserializes authenticated plaintext by default. Raw serialized object bytes can invoke object hooks when passed through a raw-encryption path and then default decryption. | 9/10 |

The advisory identifies CWE-502 and an affected range of `>=1.0.0, <1.1.0`, with no patched version listed. The working tree reviewed was `main`; the local tags observed were `1.0.0` and `1.0.1`. Confirm the full Composer release range against published package metadata before finalizing the advisory.

Cipher authentication prevents an attacker from simply forging ciphertext. Exploitability depends on an application exposing a path that authenticates attacker-influenced plaintext and later sends the resulting ciphertext through default deserialization. This library checkout does not establish such an application endpoint.

## Affected paths

| Path | Behavior and expected post-fix behavior |
|---|---|
| `Encrypter::encrypt()` → default `decrypt()` | Serialized strings continue to round-trip as strings. |
| `Encrypter::encryptString()` or `encrypt(..., false)` → default `decrypt()` | Must not instantiate serialized classes; return the original decrypted bytes as a string. |
| `Encrypter::decryptString()` or `decrypt(..., false)` | Continue returning raw bytes without deserializing. |
| `Crypt::decrypt()` | Forwards to the vulnerable default `Encrypter::decrypt()` path; must have the same hardened behavior. |
| `Crypt::decryptString()` | Continue forwarding through the raw-string path. |
| `DeterministicEncrypter::decrypt()` and `EnvelopeEncrypter::decrypt()` | Do not deserialize; no production fix is indicated. |
| `Testing\FakeEncrypter::decrypt()` | Has a separate `unserialize()` in a test fake; keep it confined to tests, not production use. |

## Remediation

Restrict PHP deserialization with `allowed_classes => false` and return a decoded value only when it is a string. For non-string decoded values, preserve the current string contract by returning the original decrypted bytes. This prevents class instantiation while retaining serialized-string behavior and leaving ciphertext encoding unchanged.

## Proof and regression tests

Use an inert test-only class whose `__wakeup()` only flips a boolean. Serialize it, encrypt those bytes through `encryptString()`, and pass the ciphertext to default `decrypt()`. Before the fix, the hook runs; after the fix, it must not run, and the result must be a string equal to the original serialized bytes. Do not use a command-execution or other harmful payload.

Extend `tests/Unit/EncrypterTest.php` and `tests/Unit/CryptTest.php` to verify:

1. The inert hook is not invoked through either `Encrypter::decrypt()` or `Crypt::decrypt()`, and neither path returns an object.
2. `decryptString()` and `decrypt(..., false)` remain raw and do not invoke hooks.
3. Default serialized-string round trips, binary data, raw data, and the existing five-cipher provider continue to pass.
4. Fixed pre-fix ciphertext fixtures from supported releases still decrypt correctly, including a previous-key case. Fixtures must be generated from the pre-fix implementation, not the patched implementation.
5. Existing tampered-ciphertext and wrong-key tests continue rejecting invalid data.

## Candidate patch and release coordination

The advisory lists candidate PRs for a `1.0.2` maintenance backport and a `1.1.0` release candidate. Both diffs apply the `allowed_classes => false` restriction in `src/Encrypter.php` and preserve the ciphertext format. Their added tests do not directly prove suppression of a loaded class's `__wakeup()` or cover the `Crypt` facade, and neither adds fixed legacy ciphertext fixtures. The PR page showed zero checks; reported local PHPUnit/PHPStan results still need CI confirmation.

The advisory states that only one PR may target `main` and that outstanding PRs must be merged or closed before publication. Select one canonical PR for `main`; close or retarget the other only if an appropriate maintenance branch exists. Do not merge both unchanged, because they share the hardening commit. Confirm the full affected Composer range and patched version before publishing the advisory.
