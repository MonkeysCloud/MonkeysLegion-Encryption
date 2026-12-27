# MonkeysLegion Encryption

Enterprise-grade **standalone cryptography** for the MonkeysLegion v2 framework.

AES-256-GCM • XChaCha20-Poly1305 • HMAC signing • key rotation • envelope encryption • keyed blind indexes • deterministic encryption • HKDF key derivation • password hashing • PHP 8.4 property hooks • PHPStan Level 9

---

## Installation

```bash
composer require monkeyscloud/monkeyslegion-encryption
```

**Requirements:** PHP ≥ 8.4 · ext-openssl · ext-sodium · ext-mbstring

---

## Quick Start

```php
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\Key;

$key = Key::generate();
$encrypter = new Encrypter($key);

$encrypted = $encrypter->encryptString('sensitive data');
$decrypted = $encrypter->decryptString($encrypted); // "sensitive data"
```

---

## Supported Ciphers

```php
use MonkeysLegion\Encryption\Enum\Cipher;

Cipher::Aes128Cbc         // AES-128-CBC + HMAC-SHA256
Cipher::Aes256Cbc         // AES-256-CBC + HMAC-SHA256
Cipher::Aes128Gcm         // AES-128-GCM (AEAD)
Cipher::Aes256Gcm         // AES-256-GCM (AEAD) — DEFAULT
Cipher::XChaCha20Poly1305 // XChaCha20-Poly1305 (libsodium AEAD)
```

```php
// Use a specific cipher
$key = Key::generate(Cipher::XChaCha20Poly1305);
$encrypter = new Encrypter($key, Cipher::XChaCha20Poly1305);
```

---

## Key Generation

```php
use MonkeysLegion\Encryption\Key\{Key, KeyGenerator};
use MonkeysLegion\Encryption\Enum\Cipher;

// Generate a key
$key = Key::generate();                          // AES-256-GCM default
$key = Key::generate(Cipher::XChaCha20Poly1305); // Sodium

// Output formats
echo $key->base64(); // "base64:r4nd0m..."
echo $key->hex();    // "6162636465..."

// From existing key
$key = Key::fromBase64('base64:YOUR_KEY_HERE');
$key = Key::fromRaw($rawBytes, Cipher::Aes256Gcm);

// Static generator
$base64 = KeyGenerator::generateBase64();
$hex    = KeyGenerator::generateHex(Cipher::XChaCha20Poly1305);

// Memory safety
$key->destroy();              // Wipes key material from memory
$key->isDestroyed();          // true
```

---

## Key Rotation (Graceful)

```php
use MonkeysLegion\Encryption\Key\{Key, KeyChain};
use MonkeysLegion\Encryption\Encrypter;

$currentKey = Key::fromBase64($newKeyString);
$oldKey     = Key::fromBase64($previousKeyString);

$keyChain = KeyChain::withRotation($currentKey, [$oldKey]);
$encrypter = new Encrypter($keyChain);

// New data encrypted with current key
$encrypted = $encrypter->encryptString('new data');

// Old data decrypted by trying all keys (current → previous)
$decrypted = $encrypter->decryptString($oldEncryptedPayload);

// Property hooks
$encrypter->usingRotation;      // true
$keyChain->hasPreviousKeys;     // true
$keyChain->keyCount;            // 2
```

---

## Purpose-Separated Keys (`KeyRing`)

Use `KeyRing` when multiple features need independent keys from the same root. Give each feature and operation a distinct, stable label (for example, `billing.invoice.v1` for encryption and `billing.webhook.v1` for signing). Labels are case-sensitive, start with an ASCII letter or digit, and may contain letters, digits, `.`, `_`, `:`, `/`, and `-`, up to 128 characters. Choose labels in trusted application code, not from request input.

```php
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\KeyRing;

// Load independent 32-byte random roots from a secret store (e.g. Key::generate()->base64()).
$ring = KeyRing::fromBase64($activeRoot, [$previousRoot]);

// New ciphertext uses the active root's derived key; reads try active, then previous.
$invoices = new Encrypter($ring->forCipher('billing.invoice.v1'));
$payload = $invoices->encryptString('invoice data');
$invoice = $invoices->decryptString($payload);

// Sign with the active key. For verification, try it first, then previous keys.
$signingKey = $ring->derive('billing.webhook.v1');
$previousSigningKeys = $ring->derivePrevious('billing.webhook.v1');
```

- Use randomly generated roots, not passwords. Treat roots and derived keys as secrets. If you pass `Key` objects to the constructor, the ring retains them by reference; destroying them prevents subsequent derivation, but does not revoke previously derived keys or chains.
- HKDF-SHA256 uses a fixed, versioned namespace and the purpose plus either the raw output length or the cipher as its context. Keep the label, output length, and cipher stable for data that must remain readable. With a non-default cipher, pass the same cipher to both `forCipher()` and `Encrypter`.
- To rotate, promote a fresh root to active and keep prior roots newest first. Keep the fallback list short; readers may try each key. Re-encrypt data or let old signatures expire before removing a root. Rebuild derived chains when changing the ring.
- This is opt-in: it does not change `EncryptionProvider`, `KeyChain`, or the ciphertext format. Data encrypted directly with a raw key will not decrypt with the derived key; read it using the legacy configuration and migrate it explicitly.

---

## Envelope Encryption (Per-Record Keys)

```php
use MonkeysLegion\Encryption\EnvelopeEncrypter;

$envelope = new EnvelopeEncrypter($masterKey);

// Encrypt — generates random DEK per record
$result = $envelope->encrypt('patient medical records');
// ['encrypted_data' => '...', 'wrapped_key' => '...', 'cipher' => 'aes-256-gcm']

// Decrypt — unwraps DEK then decrypts data
$data = $envelope->decrypt($result);

// Re-wrap with new master key (zero-downtime rotation)
$newResult = $envelope->rewrap($result, $newMasterKey);
```

---

## Deterministic Encryption (Existing API)

For new encrypted fields, use randomized authenticated encryption. If exact-match lookup is needed, add a separate [keyed blind index](#exact-match-lookup-with-a-keyed-blind-index) only after reviewing the leakage. `DeterministicEncrypter` is a separate API, not the encrypted cast default or a blind index.

```php
use MonkeysLegion\Encryption\DeterministicEncrypter;

$det = new DeterministicEncrypter($key);

// Same input → same output under the same key and cipher
$a = $det->encrypt('user@example.com');
$b = $det->encrypt('user@example.com');
assert($a === $b); // true — ciphertext exposes equality

$email = $det->decrypt($a); // "user@example.com"
```

> Deterministic ciphertext exposes equality and frequency. A blind index also leaks equality and frequency, but keeps that leakage in a separate, opt-in column while the ciphertext stays randomized.

---

## HMAC Signing

```php
use MonkeysLegion\Encryption\Hmac\HmacSigner;
use MonkeysLegion\Encryption\Enum\HmacAlgorithm;

$signer = new HmacSigner($secretKey);

// Sign
$mac = $signer->sign('webhook payload');

// Verify (constant-time comparison)
$valid = $signer->verify('webhook payload', $mac); // true

// Different algorithms
$mac512 = $signer->sign('data', null, HmacAlgorithm::Sha512);

// Structured result
$result = $signer->signResult('data');
echo $result->mac;
echo $result->length;
$result->verify($incomingMac);
```

---

## Password Hashing

```php
use MonkeysLegion\Encryption\Hash\Hasher;
use MonkeysLegion\Encryption\Enum\HashAlgorithm;

// Default: Argon2id
$hasher = new Hasher();
$hash = $hasher->hash('my-password');
$valid = $hasher->verify('my-password', $hash); // true

// Check if needs upgrade
if ($hasher->needsRehash($hash)) {
    $newHash = $hasher->hash('my-password');
}

// Hash info
$info = $hasher->info($hash);
$info->isArgon2;  // true (property hook)
$info->isBcrypt;  // false (property hook)

// Bcrypt with custom rounds
$bcrypt = new Hasher(HashAlgorithm::Bcrypt, ['rounds' => 14]);

// Argon2id with custom options
$argon = new Hasher(HashAlgorithm::Argon2id, [
    'memory'  => 131072,
    'time'    => 6,
    'threads' => 4,
]);
```

---

## Key Derivation (HKDF)

```php
use MonkeysLegion\Encryption\Key\{Key, KeyDerivation};

$kdf = new KeyDerivation(salt: random_bytes(16));
$masterKey = Key::generate();

// Derive sub-keys with context labels
$encKey  = $kdf->deriveKey($masterKey, 'encryption-v1');
$authKey = $kdf->deriveKey($masterKey, 'authentication-v1');

// Use derived keys
$encrypter = new Encrypter($encKey->toKey());

// Raw derivation
$raw = $kdf->derive($masterKey->material(), 'session-key', 32);
```

---

## Property Hooks (PHP 8.4)

```php
// Key
$key->length;      // int (hook)
$key->isValid;     // bool (hook)

// KeyChain
$chain->hasPreviousKeys; // bool (hook)
$chain->keyCount;        // int (hook)

// DerivedKey
$dk->length;    // int (hook)
$dk->isValid;   // bool (hook)

// Encrypter
$enc->cipher;         // Cipher enum (hook)
$enc->usingRotation;  // bool (hook)

// EncryptionResult
$result->isAead;    // bool (hook)
$result->isSodium;  // bool (hook)

// HashInfo
$info->isBcrypt;  // bool (hook)
$info->isArgon2;  // bool (hook)
$info->isKnown;   // bool (hook)

// HmacResult
$hmac->length;  // int (hook)
```

---

## Encrypted Casts (`#[Encrypted]`)

```php
use MonkeysLegion\Encryption\Attribute\Encrypted;

class User
{
    #[Encrypted]
    public string $email;
}
```

`#[Encrypted]` is metadata. The standalone package does not hook into persistence, create columns, rewrite queries, or transform property assignments. Use it only with a mapper that explicitly honors it, or implement the cast in your repository: `Encrypter::encryptString()` before storage and `decryptString()` on hydration. This example uses strings; serialize and validate other types explicitly, and handle `NULL` separately if your field is nullable. Size the column for the encoded ciphertext (e.g. use `TEXT`), not the plaintext. Treat missing keys and decryption errors as failures, not as a reason to store or return plaintext. Once hydrated, the value is plaintext: exclude it from logs and serialization unless disclosure is intended.

The attribute's `cipher`, `deterministic`, and `keyId` options are hints for an integration, not implemented persistence behavior. In particular, `isSearchable` reports the `deterministic` flag and does not create a query or index; `keyId` alone does not select keys or isolate tenants. Prefer the default randomized authenticated ciphertext: encrypting the lookup input again will not match stored ciphertext.

### Exact-match lookup with a keyed blind index

Keep the randomized ciphertext and store a separate token in an indexed `CHAR(64)` ASCII column (or equivalent), such as `email_lookup`. Both writes and queries must compute the token from the same canonical bytes. The helper does **not** trim, case-fold, or normalize Unicode; this example uses byte-for-byte equality. If your application needs different equality rules, define and version them explicitly and apply them on writes, lookups, and candidate verification. The empty string is a value, not `NULL`; for `NULL`, omit the token or store SQL `NULL` by explicit policy.

```php
use MonkeysLegion\Encryption\BlindIndex;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\Key;

// Load two independent 32-byte secrets from a secret store. Generate each once
// with Key::generate()->base64(), then reuse it across processes and restarts.
$encrypter = new Encrypter(Key::fromBase64($storedEncryptionKey));
$index = new BlindIndex(Key::fromBase64($storedLookupKey), 'users.email.lookup.v1');

// Write both columns atomically on insert and whenever the email changes.
$write = $pdo->prepare('UPDATE users SET email_ciphertext = ?, email_lookup = ? WHERE id = ?');
$write->execute([$encrypter->encryptString($email), $index->token($email), $userId]);

// Within the caller's authorized row scope, query the token, not the ciphertext.
$read = $pdo->prepare('SELECT id, email_ciphertext FROM users WHERE email_lookup = ?');
$read->execute([$index->token($lookupEmail)]);
foreach ($read->fetchAll(\PDO::FETCH_ASSOC) as $row) {
    $plaintext = $encrypter->decryptString($row['email_ciphertext']);
    if ($plaintext === $lookupEmail) {
        // Use the matching row; apply the same canonicalization here if configured.
    }
}
```

The SQL example assumes a single authorization scope; in a multi-tenant application add tenant/authorization predicates and consider per-tenant lookup keys or domains to prevent cross-tenant correlation. Treat token matches as candidates, not as authorization or proof that the token belongs to the row. Verify by decrypting and comparing the canonical plaintext.

`BlindIndex` requires an explicit `Key` and a stable purpose label (same syntax as `KeyRing`). Use a different purpose for each field or lookup domain. If you provision one root instead of independent secrets, derive separate keys: use `$ring->forCipher('users.email.encryption.v1')` for the `Encrypter` and `Key::fromRaw($ring->derive('users.email.lookup.v1'))` for `BlindIndex`. Do not pass the encryption key, the root itself, an application fallback key, or a password to the helper. A shared root makes both operations vulnerable if that root is compromised.

**Leakage.** Tokens are full HMAC-SHA256 digests, encoded as 64 lowercase hex characters. They support equality only, not ranges, prefixes, substring matching, or sorting by plaintext. Equal values share a token within the same key and purpose, so a database snapshot reveals duplicates and frequencies; live queries may reveal access patterns. Predictable values can be inferred from frequency or known values, and guessing is cheap if the lookup key leaks or an attacker can use the app as a lookup oracle. Avoid indexes for low-cardinality or especially sensitive fields unless this leakage is acceptable. Do not substitute an unkeyed hash or treat a token as ciphertext or a password hash.

**Rotation.** A ciphertext key change can keep existing tokens if the lookup key and purpose stay unchanged. Use `KeyChain` or `KeyRing::forCipher()` to read old ciphertext until it is re-encrypted. A lookup key, purpose, or canonicalization change creates different tokens; there is no automatic fallback. For a rolling migration, add a versioned index column, deploy readers that can query either version and writers that maintain both, then backfill the new index from decrypted values. Coordinate backfill with live writes, check coverage and matches, and switch to the new column before dropping the old column and retiring its key. With a `KeyRing`, `derivePrevious()` can supply the old lookup key during migration, but does not rewrite rows or queries. Keep the overlap short: side-by-side tokens link the two generations, and rotation cannot undo leakage from old snapshots. If old-key exposure makes overlap unacceptable, plan a cutover that temporarily disables lookup while rebuilding the index.

---

## `#[Hashed]` Attribute (Password Fields)

```php
use MonkeysLegion\Encryption\Attribute\Hashed;
use MonkeysLegion\Encryption\Enum\HashAlgorithm;

class User
{
    #[Hashed]
    public string $password;                          // Auto-hash (Argon2id default)

    #[Hashed(algorithm: HashAlgorithm::Bcrypt, options: ['rounds' => 14])]
    public string $pin;                               // Bcrypt with custom cost

    #[Hashed(algorithm: HashAlgorithm::Argon2i)]
    public string $legacyPassword;                    // Argon2i
}

// Property hooks
$attr = new Hashed();
$attr->isArgon;  // true
$attr->isBcrypt; // false
```

---

## `Crypt` Static Facade

```php
use MonkeysLegion\Encryption\Crypt;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Key\Key;

// Bootstrap (done once by the framework)
$key = Key::fromBase64(getenv('ENCRYPTION_KEY'));
Crypt::setInstance(new Encrypter($key));

// Application code — clean, static API
$encrypted = Crypt::encryptString('api-token-xyz');
$decrypted = Crypt::decryptString($encrypted);

// With serialization
$encrypted = Crypt::encrypt(['user_id' => 42]);
$data      = Crypt::decrypt($encrypted);

// Access the key
$key = Crypt::getKey();

// Reset for tests
Crypt::reset();
```

---

## Testing (Fakes)

```php
use MonkeysLegion\Encryption\Testing\{FakeEncrypter, FakeHasher};

// FakeEncrypter — reversible base64 round-trip
$fake = new FakeEncrypter($key);
$encrypted = $fake->encryptString('hello');
$decrypted = $fake->decryptString($encrypted); // "hello"

$fake->encryptCount();  // 1
$fake->decryptCount();  // 1
$fake->assertNothingEncrypted(); // throws if any operations recorded

// FakeHasher — plaintext round-trip
$hasher = new FakeHasher();
$hash = $hasher->hash('password');        // "fakehash:password"
$hasher->verify('password', $hash);       // true
```

---

## CLI Commands

```bash
# Generate a new key
php ml encryption:generate-key
php ml encryption:generate-key --cipher=xchacha20-poly1305
php ml encryption:generate-key --format=hex

# Rotate key (with instructions)
php ml encryption:rotate-key
```

---

## DI Integration

```php
use MonkeysLegion\Encryption\Provider\EncryptionProvider;

$services = EncryptionProvider::register([
    'cipher' => 'aes-256-gcm',
    'key'    => 'base64:YOUR_KEY',
    'previous_keys' => 'base64:OLD_KEY_1,base64:OLD_KEY_2',
    'hash' => [
        'algorithm' => 'argon2id',
        'memory'    => 65536,
        'time'      => 4,
        'threads'   => 4,
    ],
    'hmac' => [
        'key' => 'your-hmac-key',
    ],
]);

$encrypter = $services['encrypter']; // EncrypterInterface
$hasher    = $services['hasher'];    // HasherInterface
$hmac      = $services['hmac'];     // HmacInterface
```

---

## Configuration (`config/encryption.mlc`)

```mlc
encryption {
    cipher        = ${ENCRYPTION_CIPHER:-aes-256-gcm}
    key           = ${ENCRYPTION_KEY}
    previous_keys = ${ENCRYPTION_PREVIOUS_KEYS:-}

    hash {
        algorithm = ${HASH_ALGO:-argon2id}
        bcrypt_rounds = ${BCRYPT_ROUNDS:-12}
        argon_memory  = ${ARGON_MEMORY:-65536}
        argon_threads = ${ARGON_THREADS:-4}
        argon_time    = ${ARGON_TIME:-4}
    }

    hmac {
        algorithm = ${HMAC_ALGO:-sha256}
        key       = ${HMAC_KEY:-}
    }
}
```

---

## License

MIT © 2026 MonkeysCloud Team
