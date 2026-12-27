<?php

declare(strict_types=1);

namespace App\Services;

final readonly class PasswordService
{
    public const int MIN_LENGTH = 8;
    public const int MAX_LENGTH = 128;

    private string|int $algorithm;

    public function __construct()
    {
        $this->algorithm = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    }

    public function hash(string $plainPassword): string
    {
        return password_hash($plainPassword, $this->algorithm);
    }

    public function verify(string $plainPassword, string $hash): bool
    {
        if ($hash === '') {
            return false;
        }

        return password_verify($plainPassword, $hash);
    }

    public function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, $this->algorithm);
    }

    public function validatePolicy(string $password): ?string
    {
        $length = mb_strlen($password, 'UTF-8');

        if ($length < self::MIN_LENGTH) {
            return sprintf('A senha deve conter no mínimo %d caracteres.', self::MIN_LENGTH);
        }

        if ($length > self::MAX_LENGTH) {
            return sprintf('A senha deve conter no máximo %d caracteres.', self::MAX_LENGTH);
        }

        return null;
    }
}
