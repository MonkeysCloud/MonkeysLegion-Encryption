<?php

declare(strict_types=1);

namespace MonkeysLegion\Encryption\Tests\Unit;

use MonkeysLegion\Encryption\Encrypter;
use MonkeysLegion\Encryption\Enum\Cipher;
use MonkeysLegion\Encryption\Exception\DecryptionException;
use MonkeysLegion\Encryption\Exception\KeyException;
use MonkeysLegion\Encryption\Key\Key;
use MonkeysLegion\Encryption\Key\KeyRing;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class KeyRingTest extends TestCase
{
    public function testVersionOneHkdfFormatIsStable(): void
    {
        $root = Key::fromRaw(implode('', array_map(chr(...), range(0, 31))));
        $ring = new KeyRing($root);

        self::assertSame(
            '556eb07b092ddef58d90376b7765c8eda4ba77113f6bd7a4256c21e894e77537',
            bin2hex($ring->derive('billing.invoice.v1')),
        );
        self::assertSame(
            'ed368aebd2acee68b8cc71fc43e1088c8a812cd19df316384a57f143b6f55308',
            $ring->forCipher('billing.invoice.v1')->current()->hex(),
        );
    }

    public function testSeparatesPurposesCiphersAndRawLengths(): void
    {
        $root = Key::generate();
        $ring = new KeyRing($root);
        $raw = $ring->derive('billing.invoice.v1');
        $aes = $ring->forCipher('billing.invoice.v1')->current();
        $sodium = $ring->forCipher('billing.invoice.v1', Cipher::XChaCha20Poly1305)->current();
        $short = $ring->forCipher('billing.invoice.v1', Cipher::Aes128Gcm)->current();

        self::assertSame($raw, KeyRing::fromBase64($root->base64())->derive('billing.invoice.v1'));
        self::assertNotSame($root->material(), $raw);
        self::assertNotSame($raw, $ring->derive('billing.webhook.v1'));
        self::assertNotSame($raw, $aes->material());
        self::assertNotSame($aes->material(), $sodium->material());
        self::assertSame(Cipher::XChaCha20Poly1305, $sodium->cipher);
        self::assertSame(16, $short->length);
        self::assertNotSame(substr($aes->material(), 0, 16), $short->material());
        self::assertNotSame(substr($raw, 0, 16), $ring->derive('billing.invoice.v1', 16));
        self::assertSame([], $ring->derivePrevious('billing.invoice.v1'));
        self::assertSame(1, $ring->forCipher('billing.invoice.v1')->keyCount);
    }

    public function testPreviousDerivationsMatchOldActiveKeysInOrder(): void
    {
        $active = Key::generate();
        $previous = Key::generate();
        $oldest = Key::generate();
        $rotated = KeyRing::fromBase64($active->base64(), [$previous->base64(), base64_encode($oldest->material())]);
        $purpose = 'billing.webhook.v1';

        self::assertSame((new KeyRing($active))->derive($purpose), $rotated->derive($purpose));
        self::assertSame([
            (new KeyRing($previous))->derive($purpose, 48),
            (new KeyRing($oldest))->derive($purpose, 48),
        ], $rotated->derivePrevious($purpose, 48));
    }

    public function testRotatedChainReadsOldPayloadsAndWritesWithActiveKey(): void
    {
        $active = new KeyRing($newRoot = Key::generate());
        $previous = new KeyRing($oldRoot = Key::generate());
        $oldest = new KeyRing($oldestRoot = Key::generate());
        $rotated = new KeyRing($newRoot, [$oldRoot, $oldestRoot]);
        $purpose = 'billing.invoice.v1';
        $cipher = Cipher::XChaCha20Poly1305;
        $chain = $rotated->forCipher($purpose, $cipher);
        $writer = new Encrypter($chain, $cipher);

        self::assertSame(3, $chain->keyCount);
        self::assertSame([
            $previous->forCipher($purpose, $cipher)->current()->hex(),
            $oldest->forCipher($purpose, $cipher)->current()->hex(),
        ], array_map(static fn (Key $key): string => $key->hex(), $chain->previous()));

        $old = (new Encrypter($previous->forCipher($purpose, $cipher), $cipher))->encryptString('old');
        $older = (new Encrypter($oldest->forCipher($purpose, $cipher), $cipher))->encryptString('older');
        self::assertSame('old', $writer->decryptString($old));
        self::assertSame('older', $writer->decryptString($older));

        $activeOnly = new Encrypter($active->forCipher($purpose, $cipher), $cipher);
        self::assertSame('new', $activeOnly->decryptString($writer->encryptString('new')));

        $this->expectException(DecryptionException::class);
        $activeOnly->decryptString($old);
    }

    public function testDifferentPurposeCannotReadPayloadEvenWithSameRoot(): void
    {
        $ring = new KeyRing(Key::generate());
        $payload = (new Encrypter($ring->forCipher('billing.invoice.v1')))->encryptString('invoice');

        $this->expectException(DecryptionException::class);
        (new Encrypter($ring->forCipher('billing.receipt.v1')))->decryptString($payload);
    }

    #[DataProvider('invalidPurposes')]
    public function testRejectsInvalidPurposeEvenWithoutPreviousKeys(string $purpose): void
    {
        $this->expectException(KeyException::class);
        (new KeyRing(Key::generate()))->derivePrevious($purpose);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidPurposes(): iterable
    {
        yield 'empty' => [''];
        yield 'whitespace' => [' '];
        yield 'NUL' => ["billing\0invoice"];
        yield 'trailing whitespace' => ["billing\n"];
        yield 'too long' => [str_repeat('a', 129)];
    }

    #[DataProvider('invalidLengths')]
    public function testRejectsInvalidLengthEvenWithoutPreviousKeys(int $length): void
    {
        $this->expectException(KeyException::class);
        (new KeyRing(Key::generate()))->derivePrevious('billing.webhook.v1', $length);
    }

    /** @return iterable<array{int}> */
    public static function invalidLengths(): iterable
    {
        yield [0];
        yield [8161];
    }

    public function testRejectsInvalidPreviousKeyEncoding(): void
    {
        $this->expectException(KeyException::class);
        KeyRing::fromBase64(Key::generate()->base64(), ['not valid base64!']);
    }

    public function testRejectsNonListPreviousKeys(): void
    {
        $this->expectException(KeyException::class);
        new KeyRing(Key::generate(), [1 => Key::generate()]);
    }

    public function testRejectsShortRoots(): void
    {
        $this->expectException(KeyException::class);
        new KeyRing(Key::generate(Cipher::Aes128Gcm));
    }

    public function testRejectsDestroyedPreviousRoot(): void
    {
        $destroyed = Key::generate();
        $destroyed->destroy();

        $this->expectException(KeyException::class);
        new KeyRing(Key::generate(), [$destroyed]);
    }

    public function testCannotDeriveFromRootDestroyedAfterConstruction(): void
    {
        $root = Key::generate();
        $ring = new KeyRing($root);
        $root->destroy();

        $this->expectException(KeyException::class);
        $ring->derive('billing.webhook.v1');
    }

    public function testDebugOutputDoesNotExposeRoots(): void
    {
        $root = Key::fromRaw(str_repeat('A', 32));
        $ring = new KeyRing($root, [Key::fromRaw(str_repeat('B', 32))]);

        ob_start();
        var_dump($ring);
        $dump = (string) ob_get_clean();

        self::assertStringContainsString('keyCount', $dump);
        self::assertStringNotContainsString('keyMaterial', $dump);
        self::assertStringNotContainsString(str_repeat('A', 32), $dump);
        self::assertStringNotContainsString(str_repeat('B', 32), $dump);
    }

    public function testCannotSerializeKeyRing(): void
    {
        $this->expectException(KeyException::class);
        serialize(new KeyRing(Key::generate()));
    }
}
