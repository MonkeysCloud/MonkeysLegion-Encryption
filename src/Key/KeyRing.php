<?php

declare(strict_types=1);

/**
 * MonkeysLegion Framework — Encryption Package
 *
 * @copyright 2026 MonkeysCloud Team
 * @license   MIT
 */

namespace MonkeysLegion\Encryption\Key;

use MonkeysLegion\Encryption\Enum\Cipher;
use MonkeysLegion\Encryption\Exception\KeyException;
use SensitiveParameter;

/**
 * Derives purpose-specific keys from an active root and optional previous roots.
 * Root keys are never returned. Previous keys are for read/verify fallback only.
 */
final class KeyRing
{
    private const ROOT_LENGTH = 32;
    private const INFO_PREFIX = "monkeyslegion.encryption.keyring.v1\0";

    /** @var list<Key> */
    private readonly array $previousKeys;

    private readonly KeyDerivation $kdf;

    /**
     * @param Key       $currentKey   A 32-byte random root key.
     * @param list<Key> $previousKeys Previous root keys, newest first.
     */
    public function __construct(
        #[SensitiveParameter] private readonly Key $currentKey,
        #[SensitiveParameter] array $previousKeys = [],
    ) {
        self::validateRoot($currentKey);
        self::requireList($previousKeys);

        $validated = [];
        foreach ($previousKeys as $key) {
            $validated[] = self::validateRoot($key);
        }

        $this->previousKeys = $validated;
        $this->kdf = new KeyDerivation();
    }

    /**
     * Load 32-byte random roots from base64, with or without the `base64:` prefix.
     *
     * @param list<string> $previousKeys Previous root keys, newest first.
     */
    public static function fromBase64(
        #[SensitiveParameter] string $currentKey,
        #[SensitiveParameter] array $previousKeys = [],
    ): self {
        $current = Key::fromBase64($currentKey);
        self::requireList($previousKeys);

        $previous = [];
        foreach ($previousKeys as $key) {
            $previous[] = self::decodeRoot($key);
        }

        return new self($current, $previous);
    }

    /** Derive the active raw key for a purpose (e.g. signing). */
    public function derive(string $purpose, int $length = 32): string
    {
        $info = self::rawInfo($purpose, $length);

        return $this->kdf->derive($this->currentKey->material(), $info, $length);
    }

    /**
     * Derive previous raw keys for read/verify fallback, newest first.
     *
     * @return list<string>
     */
    public function derivePrevious(string $purpose, int $length = 32): array
    {
        $info = self::rawInfo($purpose, $length);

        $previous = [];
        foreach ($this->previousKeys as $key) {
            $previous[] = $this->kdf->derive($key->material(), $info, $length);
        }

        return $previous;
    }

    /** Build a purpose-specific encryption chain: active key for writes, previous keys for reads. */
    public function forCipher(string $purpose, Cipher $cipher = Cipher::Aes256Gcm): KeyChain
    {
        $info = self::info($purpose, "cipher:{$cipher->value}");
        $current = $this->kdf->deriveKey($this->currentKey, $info, $cipher)->toKey();
        $previous = [];
        foreach ($this->previousKeys as $key) {
            $previous[] = $this->kdf->deriveKey($key, $info, $cipher)->toKey();
        }

        return new KeyChain($current, $previous);
    }

    /** @return array{keyCount: int} */
    public function __debugInfo(): array
    {
        return ['keyCount' => 1 + count($this->previousKeys)];
    }

    public function __serialize(): never
    {
        throw new KeyException('Key rings must not be serialized.');
    }

    /** @param array<array-key, mixed> $data */
    public function __unserialize(#[SensitiveParameter] array $data): never
    {
        throw new KeyException('Key rings must not be unserialized.');
    }

    private static function rawInfo(string $purpose, int $length): string
    {
        if ($length < 1 || $length > 255 * 32) {
            throw new KeyException('Invalid derived key length.');
        }

        return self::info($purpose, "raw:{$length}");
    }

    private static function info(string $purpose, string $domain): string
    {
        if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:\/-]{0,127}\z/', $purpose) !== 1) {
            throw new KeyException('Invalid key purpose: use a stable, non-empty ASCII label of at most 128 characters.');
        }

        return self::INFO_PREFIX . $domain . "\0" . $purpose;
    }

    /** @param array<array-key, mixed> $keys */
    private static function requireList(#[SensitiveParameter] array $keys): void
    {
        if (!array_is_list($keys)) {
            throw new KeyException('Previous root keys must be a list.');
        }
    }

    private static function validateRoot(#[SensitiveParameter] mixed $key): Key
    {
        if (!$key instanceof Key) {
            throw new KeyException('Root keys must be Key instances.');
        }

        if ($key->isDestroyed()) {
            throw KeyException::destroyed();
        }

        if ($key->length !== self::ROOT_LENGTH) {
            throw KeyException::invalidLength(self::ROOT_LENGTH, $key->length);
        }

        return $key;
    }

    private static function decodeRoot(#[SensitiveParameter] mixed $encoded): Key
    {
        if (!is_string($encoded)) {
            throw new KeyException('Encoded root keys must be base64 strings.');
        }

        return Key::fromBase64($encoded);
    }
}
