<?php

declare(strict_types=1);

namespace MonkeysLegion\Encryption\Tests\Unit;

use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\EncryptionResult;
use MonkeysLegion\Encryption\Enum\Cipher;
use MonkeysLegion\Encryption\Exception\DecryptionException;
use MonkeysLegion\Encryption\Key\Key;
use MonkeysLegion\Encryption\Key\KeyChain;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class EncrypterWakeupProbe
{
    public static bool $hookCalled = false;

    public function __wakeup(): void
    {
        self::$hookCalled = true;
    }
}

final class EncrypterUnserializeProbe
{
    public static bool $hookCalled = false;

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        self::$hookCalled = true;
    }
}

final class EncrypterTest extends TestCase
{
    // ── Round-trip per cipher ──────────────────────────────────

    #[Test]
    #[DataProvider('cipherProvider')]
    public function encrypt_decrypt_round_trip(Cipher $cipher): void
    {
        $key = Key::generate($cipher);
        $enc = new Encrypter($key, $cipher);

        $plain = 'Hello MonkeysLegion!';
        $encrypted = $enc->encryptString($plain);

        self::assertNotSame($plain, $encrypted);
        self::assertSame($plain, $enc->decryptString($encrypted));
    }

    #[Test]
    #[DataProvider('cipherProvider')]
    public function encrypt_with_serialization(Cipher $cipher): void
    {
        $key = Key::generate($cipher);
        $enc = new Encrypter($key, $cipher);

        $plain = 'Serialized value';
        $encrypted = $enc->encrypt($plain, true);
        $decrypted = $enc->decrypt($encrypted, true);

        self::assertSame($plain, $decrypted);
    }

    #[Test]
    public function decrypt_only_unwraps_serialized_strings(): void
    {
        $enc = new Encrypter(Key::generate());
        $plain = "binary\0\xff";
        $encrypted = $enc->encrypt($plain);

        self::assertSame($plain, $enc->decrypt($encrypted));
        self::assertSame(serialize($plain), $enc->decryptString($encrypted));

        foreach (['plain text', serialize(false)] as $raw) {
            self::assertSame($raw, $enc->decrypt($enc->encryptString($raw)));
        }
    }

    #[Test]
    public function decrypt_does_not_autoload_serialized_classes(): void
    {
        $enc = new Encrypter(Key::generate());
        // An inert, empty fixture with no class definition or deserialization hooks.
        $class = __NAMESPACE__ . '\\MissingEncrypterFixture';
        $raw = sprintf('O:%d:"%s":0:{}', strlen($class), $class);
        $autoloaded = false;
        $loader = static function (string $name) use ($class, &$autoloaded): void {
            if ($name === $class) {
                $autoloaded = true;
            }
        };

        spl_autoload_register($loader);
        try {
            self::assertSame($raw, $enc->decrypt($enc->encryptString($raw)));
            self::assertFalse($autoloaded);
        } finally {
            spl_autoload_unregister($loader);
        }
    }

    #[Test]
    #[DataProvider('cipherProvider')]
    public function decrypt_does_not_invoke_wakeup(Cipher $cipher): void
    {
        $enc = new Encrypter(Key::generate($cipher), $cipher);

        EncrypterWakeupProbe::$hookCalled = false;
        $wakeupData = serialize(new EncrypterWakeupProbe());
        $wakeupPayload = $enc->encryptString($wakeupData);
        $rawWakeupData = $enc->decryptString($wakeupPayload);
        self::assertSame($wakeupData, $rawWakeupData);
        self::assertFalse(EncrypterWakeupProbe::$hookCalled);
        self::assertSame($wakeupData, $enc->decrypt($wakeupPayload, false));
        self::assertFalse(EncrypterWakeupProbe::$hookCalled);

        $decryptedWakeupData = $enc->decrypt($wakeupPayload);
        self::assertSame($wakeupData, $decryptedWakeupData);
        self::assertFalse(EncrypterWakeupProbe::$hookCalled);
    }

    #[Test]
    #[DataProvider('cipherProvider')]
    public function decrypt_does_not_invoke_unserialize_hook(Cipher $cipher): void
    {
        $enc = new Encrypter(Key::generate($cipher), $cipher);
        EncrypterUnserializeProbe::$hookCalled = false;
        $unserializeData = serialize(new EncrypterUnserializeProbe());
        $unserializePayload = $enc->encryptString($unserializeData);
        $decryptedUnserializeData = $enc->decrypt($unserializePayload);
        self::assertSame($unserializeData, $decryptedUnserializeData);
        self::assertFalse(EncrypterUnserializeProbe::$hookCalled);
    }

    /**
     * @return iterable<string, array{Cipher}>
     */
    public static function cipherProvider(): iterable
    {
        yield 'AES-128-CBC' => [Cipher::Aes128Cbc];
        yield 'AES-256-CBC' => [Cipher::Aes256Cbc];
        yield 'AES-128-GCM' => [Cipher::Aes128Gcm];
        yield 'AES-256-GCM' => [Cipher::Aes256Gcm];
        yield 'XChaCha20-Poly1305' => [Cipher::XChaCha20Poly1305];
    }

    #[Test]
    #[DataProvider('legacyCiphertextProvider')]
    public function decrypts_pre_fix_serialized_string_ciphertext(Cipher $cipher, string $encodedPayload): void
    {
        $payload = base64_decode($encodedPayload, true);
        if ($payload === false) {
            self::fail('Legacy ciphertext fixture must be valid base64.');
        }

        $key = Key::fromRaw(str_repeat("\x01", $cipher->keyLength()), $cipher);
        $enc = new Encrypter($key, $cipher);

        self::assertSame('Legacy compatibility string', $enc->decrypt($payload));
    }

    /**
     * @return iterable<string, array{Cipher, string}>
     */
    public static function legacyCiphertextProvider(): iterable
    {
        // Generated with pre-fix revision 05a151f and a 0x01 test key per cipher.
        yield 'AES-128-CBC' => [
            Cipher::Aes128Cbc,
            'ZXlKcGRpSTZJaTlQVWtnMldHUmxNbE5TWVVReE1VdDRkbWNyUlhjOVBTSXNJblpoYkhWbElqb2lVaXRNYzNWaGJXWjVaM0ZFZW10UFJrUmxORU4yWVRWNFlsZHZWM0JXUkdWTlZETjVNa0lyVFdRMWRsZEVhRmc0T1hGR1lXZFlSbTF6ZVd0UE5XbEhWaUlzSW0xaFl5STZJalJrWVdJME1UTTVPVGt6TVROaFpqRXdZMkV6WlRrellqQmhZV0UyWlRVd1l6bGtPV00zWWpJNVlURXdNREU1TnpreE16RmtZekJtWVdRMllUYzVOak1pTENKMFlXY2lPaUlpTENKamFYQm9aWElpT2lKaFpYTXRNVEk0TFdOaVl5Sjk=',
        ];
        yield 'AES-256-CBC' => [
            Cipher::Aes256Cbc,
            'ZXlKcGRpSTZJbTVwU3paTk5WVlJZV1ZRTkVVMFVYYzNOMkpwYjJjOVBTSXNJblpoYkhWbElqb2lObTB4VmpoMGJGbERWVzB5Um5sMk1qVnhPVzUzY0cxTFVFSldRM1VyZVZSR1ZFWnNaMWxHUm14amJXbEVjVnBQVmxSRmJUbHNkbXRKTkVsT01EUnRkQ0lzSW0xaFl5STZJak5qTnpGaFpEZ3hZemhqWldFMk1XWmpNMkV3WmpJd09HWXdaakV5TWpJNU1XTTVZelptTVRJeVpHRXhNalF6TXpkalpqbG1ORFV5TjJJelpHVTFOaklpTENKMFlXY2lPaUlpTENKamFYQm9aWElpT2lKaFpYTXRNalUyTFdOaVl5Sjk=',
        ];
        yield 'AES-128-GCM' => [
            Cipher::Aes128Gcm,
            'ZXlKcGRpSTZJbkkyVURneGIxbFNjMkp5UlRCa1JGRWlMQ0oyWVd4MVpTSTZJblo1UzA5cE4yaGhUWFJtV0ROdE5YcHZSRmx1VWpsRll5dFdRMmRLYTFGS1RraHRjWGxPUjB4blZuaHZSbFpuUFNJc0ltMWhZeUk2SWlJc0luUmhaeUk2SW5aTVdtaHlMMm93TDA1UWJUUnhVVWQ2V0dwSWVYYzlQU0lzSW1OcGNHaGxjaUk2SW1GbGN5MHhNamd0WjJOdEluMD0=',
        ];
        yield 'AES-256-GCM' => [
            Cipher::Aes256Gcm,
            'ZXlKcGRpSTZJbTV4Y0Vadk9XOUVkMFJ2UlRWR1lYZ2lMQ0oyWVd4MVpTSTZJazE1UkZCR0sxZEljVWh5ZUZGcmRtMWlWVWNyVW5KQlFXazVhbVJXUW1WdmRFNUxNVXRoUVdGc2NuZFhVaXQzUFNJc0ltMWhZeUk2SWlJc0luUmhaeUk2SW1JeFpFeFlWbmxDWVROSEsyVkdRalZzYkdWaWQyYzlQU0lzSW1OcGNHaGxjaUk2SW1GbGN5MHlOVFl0WjJOdEluMD0=',
        ];
        yield 'XChaCha20-Poly1305' => [
            Cipher::XChaCha20Poly1305,
            'ZXlKcGRpSTZJbTFHTUZkc00wZEVRMEptV1doUlVIVk1LelF3TTBWNlptcHFObFU1UnpFcklpd2lkbUZzZFdVaU9pSkJOMnhOY0hGTGVEVlpVbGxqYjIxTVJtUmFabFJZTTNaeWVscDRiMk16TWtSbmJHdFpjWE5UU1hGVVYyNHpRa2czYTJkdVFXMHJWVnBETXpaRE1sZzJObVUzTHlJc0ltMWhZeUk2SWlJc0luUmhaeUk2SWlJc0ltTnBjR2hsY2lJNkluaGphR0ZqYUdFeU1DMXdiMng1TVRNd05TSjk=',
        ];
    }

    // ── Key rotation ──────────────────────────────────────────

    #[Test]
    public function key_rotation_decrypts_old_key(): void
    {
        $oldKey = Key::generate();
        $newKey = Key::generate();

        // Encrypt with old key
        $oldEnc = new Encrypter($oldKey);
        $encrypted = $oldEnc->encryptString('secret');

        // Rotate: new key + old as previous
        $chain = KeyChain::withRotation($newKey, [$oldKey]);
        $rotatedEnc = new Encrypter($chain);

        self::assertSame('secret', $rotatedEnc->decryptString($encrypted));
    }

    #[Test]
    public function decrypt_does_not_invoke_wakeup_after_key_rotation(): void
    {
        $oldKey = Key::generate();
        $rotatedEnc = new Encrypter(KeyChain::withRotation(Key::generate(), [$oldKey]));
        $plain = serialize(new EncrypterWakeupProbe());
        $payload = (new Encrypter($oldKey))->encryptString($plain);

        EncrypterWakeupProbe::$hookCalled = false;
        self::assertSame($plain, $rotatedEnc->decrypt($payload));
        self::assertFalse(EncrypterWakeupProbe::$hookCalled);
    }

    #[Test]
    public function key_rotation_encrypts_with_current_key(): void
    {
        $newKey = Key::generate();
        $oldKey = Key::generate();

        $chain = KeyChain::withRotation($newKey, [$oldKey]);
        $enc = new Encrypter($chain);

        $encrypted = $enc->encryptString('new data');

        // Should be decryptable with current key alone
        $singleEnc = new Encrypter($newKey);
        self::assertSame('new data', $singleEnc->decryptString($encrypted));
    }

    // ── Property hooks ────────────────────────────────────────

    #[Test]
    public function cipher_property_hook(): void
    {
        $key = Key::generate(Cipher::Aes128Gcm);
        $enc = new Encrypter($key, Cipher::Aes128Gcm);

        self::assertSame(Cipher::Aes128Gcm, $enc->cipher);
    }

    #[Test]
    public function using_rotation_property_hook(): void
    {
        $key = Key::generate();
        $enc = new Encrypter($key);
        self::assertFalse($enc->usingRotation);

        $chain = KeyChain::withRotation($key, [Key::generate()]);
        $enc2 = new Encrypter($chain);
        self::assertTrue($enc2->usingRotation);
    }

    // ── Structured result ─────────────────────────────────────

    #[Test]
    public function encrypt_result_returns_encryption_result(): void
    {
        $key = Key::generate();
        $enc = new Encrypter($key);

        $result = $enc->encryptResult('test');

        self::assertInstanceOf(EncryptionResult::class, $result);
        self::assertTrue($result->isAead);
        self::assertFalse($result->isSodium);
        self::assertSame('test', $enc->decryptString($result->payload));
    }

    // ── Tamper detection ──────────────────────────────────────

    #[Test]
    public function tampered_payload_throws(): void
    {
        $key = Key::generate();
        $enc = new Encrypter($key);

        $encrypted = $enc->encryptString('genuine');

        // Tamper by flipping a character
        $tampered = substr($encrypted, 0, -2) . 'XX';

        $this->expectException(DecryptionException::class);
        $enc->decryptString($tampered);
    }

    #[Test]
    public function wrong_key_throws(): void
    {
        $key1 = Key::generate();
        $key2 = Key::generate();

        $enc1 = new Encrypter($key1);
        $enc2 = new Encrypter($key2);

        $encrypted = $enc1->encryptString('secret');

        $this->expectException(DecryptionException::class);
        $enc2->decryptString($encrypted);
    }

    // ── getKey ─────────────────────────────────────────────────

    #[Test]
    public function get_key_returns_current_key(): void
    {
        $key = Key::generate();
        $enc = new Encrypter($key);

        self::assertSame($key, $enc->getKey());
    }
}
