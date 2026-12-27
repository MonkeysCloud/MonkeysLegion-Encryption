<?php

declare(strict_types=1);

/**
 * MonkeysLegion Framework — Encryption Package
 *
 * @copyright 2026 MonkeysCloud Team
 * @license   MIT
 */

namespace MonkeysLegion\Encryption\Attribute;

use MonkeysLegion\Encryption\Enum\Cipher;

use Attribute;

/**
 * Metadata for a persistence integration that encrypts and decrypts a property.
 * This attribute alone does not transform values or make them queryable.
 *
 * @example
 *   #[Encrypted]
 *   public string $ssn;
 *
 *   #[Encrypted(cipher: Cipher::XChaCha20Poly1305)]
 *   public string $medicalRecord;
 */
#[Attribute(Attribute::TARGET_PROPERTY)]
final class Encrypted
{
    /**
     * @param Cipher|null $cipher        Request a cipher override from the integration.
     * @param bool        $deterministic Request deterministic encryption from the integration (not a blind index).
     * @param string      $keyId         Key selection hint; the standalone attribute does not resolve it.
     */
    public function __construct(
        public readonly ?Cipher $cipher = null,
        public readonly bool $deterministic = false,
        public readonly string $keyId = 'default',
    ) {}

    /**
     * Whether deterministic encryption was requested; not a guarantee of query support.
     */
    public bool $isSearchable {
        get => $this->deterministic;
    }

    /**
     * Whether a custom cipher is specified.
     */
    public bool $hasCustomCipher {
        get => $this->cipher !== null;
    }
}
