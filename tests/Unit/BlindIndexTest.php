<?php

declare(strict_types=1);

namespace MonkeysLegion\Encryption\Tests\Unit;

use InvalidArgumentException;
use MonkeysLegion\Encryption\BlindIndex;
use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Enum\Cipher;
use MonkeysLegion\Encryption\Exception\KeyException;
use MonkeysLegion\Encryption\Key\Key;
use MonkeysLegion\Encryption\Key\KeyRing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class BlindIndexTest extends TestCase
{
    public function testVersionOneFormatIsStableForBinaryInput(): void
    {
        $key = Key::fromRaw(implode('', array_map(chr(...), range(0, 31))));
        $index = new BlindIndex($key, 'users.email.lookup.v1');

        self::assertSame(
            '8f7388dc4e8768ef873a19746b481fbdb192c0829487d5b4808eab8c82bc85c4',
            $index->token("a\0b\xff"),
        );
    }

    public function testTokensAreStableAcrossInstancesAndUseExactBytes(): void
    {
        $key = Key::generate();
        $index = new BlindIndex($key, 'users.email.lookup.v1');
        $reloaded = new BlindIndex(Key::fromBase64($key->base64()), 'users.email.lookup.v1');
        $value = 'Alice@example.test';

        self::assertMatchesRegularExpression('/\A[0-9a-f]{64}\z/', $index->token($value));
        self::assertSame($index->token($value), $reloaded->token($value));
        self::assertNotSame($index->token($value), $index->token(strtolower($value)));
        self::assertNotSame($index->token($value), $index->token($value . ' '));
        self::assertNotSame($index->token("\u{00e9}"), $index->token("e\u{0301}"));
        self::assertSame($index->token(''), $reloaded->token(''));
        self::assertNotSame($index->token(''), $index->token("\0"));
    }

    public function testTokensChangeWithKeyOrPurpose(): void
    {
        $key = Key::generate();
        $purpose = 'users.email.lookup.v1';
        $value = 'alice@example.test';
        $index = new BlindIndex($key, $purpose);

        self::assertNotSame($index->token($value), (new BlindIndex(Key::generate(), $purpose))->token($value));
        self::assertNotSame($index->token($value), (new BlindIndex($key, 'customers.email.lookup.v1'))->token($value));
    }

    public function testLookupWorksAlongsideRandomizedCiphertextAndExplicitRotation(): void
    {
        $oldRoot = Key::generate();
        $oldRing = new KeyRing($oldRoot);
        $newRing = new KeyRing(Key::generate(), [$oldRoot]);
        $purpose = 'users.email.lookup.v1';
        $value = 'alice@example.test';
        $writer = new Encrypter($oldRing->forCipher('users.email.encryption.v1'));
        $reader = new Encrypter($newRing->forCipher('users.email.encryption.v1'));
        $originalIndex = new BlindIndex(Key::fromRaw($oldRing->derive($purpose)), $purpose);
        $oldIndex = new BlindIndex(Key::fromRaw($newRing->derivePrevious($purpose)[0]), $purpose);
        $newIndex = new BlindIndex(Key::fromRaw($newRing->derive($purpose)), $purpose);

        $row = ['ciphertext' => $writer->encryptString($value), 'lookup' => $originalIndex->token($value)];
        self::assertNotSame($row['ciphertext'], $writer->encryptString($value));
        self::assertNotSame($row['lookup'], $newIndex->token($value));
        self::assertSame($row['lookup'], $oldIndex->token($value));
        $plaintext = $reader->decryptString($row['ciphertext']);
        self::assertSame($value, $plaintext);
        self::assertSame($newIndex->token($value), $newIndex->token($plaintext));
    }

    #[DataProvider('invalidPurposes')]
    public function testRejectsInvalidPurposes(string $purpose): void
    {
        $this->expectException(InvalidArgumentException::class);
        new BlindIndex(Key::generate(), $purpose);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidPurposes(): iterable
    {
        yield 'empty' => [''];
        yield 'whitespace' => ['users email'];
        yield 'trailing newline' => ["users.email\n"];
        yield 'embedded delimiter' => ["users\0email"];
        yield 'too long' => [str_repeat('a', 129)];
    }

    public function testRejectsShortKeys(): void
    {
        $this->expectException(KeyException::class);
        new BlindIndex(Key::generate(Cipher::Aes128Gcm), 'users.email.lookup.v1');
    }

    public function testRejectsAlreadyDestroyedKeys(): void
    {
        $key = Key::generate();
        $key->destroy();

        $this->expectException(KeyException::class);
        new BlindIndex($key, 'users.email.lookup.v1');
    }

    public function testDoesNotUseKeyAfterDestruction(): void
    {
        $key = Key::generate();
        $index = new BlindIndex($key, 'users.email.lookup.v1');
        $key->destroy();

        $this->expectException(KeyException::class);
        $index->token('alice@example.test');
    }
}
