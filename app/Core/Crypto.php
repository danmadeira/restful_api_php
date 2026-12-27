<?php

declare(strict_types=1);

namespace App\Core;

use InvalidArgumentException;
use RuntimeException;

final readonly class Crypto
{
    private const string CIPHER = 'aes-256-gcm';
    private const int IV_LENGTH = 12;
    private const int TAG_LENGTH = 16;

    private string $binaryKey;

    public function __construct(string $hexKey)
    {
        if (preg_match('/^[0-9a-fA-F]{64}$/', $hexKey) !== 1) {
            throw new InvalidArgumentException(
                'A chave de criptografia deve conter exatamente 64 caracteres hexadecimais (32 bytes).'
            );
        }

        $decoded = hex2bin($hexKey);
        if ($decoded === false || strlen($decoded) !== 32) {
            throw new InvalidArgumentException('Falha ao decodificar a chave de criptografia.');
        }

        $this->binaryKey = $decoded;
    }

    public static function generateHexKey(): string
    {
        return bin2hex(random_bytes(32));
    }

    public function encrypt(string $plaintext): string
    {
        $iv = random_bytes(self::IV_LENGTH);
        $tag = '';

        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->binaryKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            self::TAG_LENGTH
        );

        if ($ciphertext === false || strlen($tag) !== self::TAG_LENGTH) {
            throw new RuntimeException('Falha ao criptografar o dado com AES-256-GCM.');
        }

        return base64_encode($iv . $tag . $ciphertext);
    }

    public function decrypt(string $encodedPayload): string
    {
        $raw = base64_decode($encodedPayload, true);
        if ($raw === false || strlen($raw) < (self::IV_LENGTH + self::TAG_LENGTH)) {
            throw new RuntimeException('Payload criptografado inválido ou corrompido.');
        }

        $iv = substr($raw, 0, self::IV_LENGTH);
        $tag = substr($raw, self::IV_LENGTH, self::TAG_LENGTH);
        $ciphertext = substr($raw, self::IV_LENGTH + self::TAG_LENGTH);

        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->binaryKey,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            ''
        );

        if ($plaintext === false) {
            throw new RuntimeException('Falha na verificação de integridade ou descriptografia dos dados.');
        }

        return $plaintext;
    }
}
