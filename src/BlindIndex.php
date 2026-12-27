<?php

declare(strict_types=1);

/**
 * MonkeysLegion Framework — Encryption Package
 *
 * @copyright 2026 MonkeysCloud Team
 * @license   MIT
 */

namespace MonkeysLegion\Encryption;

use InvalidArgumentException;
use MonkeysLegion\Encryption\Exception\KeyException;
use MonkeysLegion\Encryption\Key\Key;
use SensitiveParameter;

/**
 * Computes stable exact-match tokens over caller-supplied bytes.
 * Use a dedicated key and a distinct, stable purpose for each lookup domain.
 */
final class BlindIndex
{
    private const KEY_LENGTH = 32;
    private const PREFIX = "monkeyslegion.encryption.blind-index.v1\0";

    /**
     * @param Key $key Dedicated 32-byte random or purpose-derived key.
     * @param string $purpose Trusted application label, e.g. `users.email.lookup.v1`.
     */
    public function __construct(
        #[SensitiveParameter] private readonly Key $key,
        private readonly string $purpose,
    ) {
        if ($key->isDestroyed()) {
            throw KeyException::destroyed();
        }

        if ($key->length !== self::KEY_LENGTH) {
            throw KeyException::invalidLength(self::KEY_LENGTH, $key->length);
        }

        if (preg_match('/\A[A-Za-z0-9][A-Za-z0-9._:\/-]{0,127}\z/', $purpose) !== 1) {
            throw new InvalidArgumentException('Invalid blind index purpose: use a stable, non-empty ASCII label of at most 128 characters.');
        }
    }

    /**
     * Return a full HMAC-SHA256 token as 64 lowercase hex characters.
     * No normalization is applied. An empty string is indexed as a real value.
     */
    public function token(#[SensitiveParameter] string $value): string
    {
        return hash_hmac('sha256', self::PREFIX . $this->purpose . "\0" . $value, $this->key->material());
    }

    /** @return array{purpose: string} */
    public function __debugInfo(): array
    {
        return ['purpose' => $this->purpose];
    }
}
