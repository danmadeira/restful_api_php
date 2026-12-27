<?php

declare(strict_types=1);

namespace App\Core;

final readonly class Csrf
{
    public const string FIELD_NAME = '_csrf_token';
    public const string HEADER_NAME = 'X-CSRF-Token';

    private const string SESSION_KEY = '_csrf_token';

    public function __construct(
        private Session $session,
    ) {
    }

    public function getToken(): string
    {
        $existing = $this->session->get(self::SESSION_KEY);
        if (is_string($existing) && strlen($existing) === 64) {
            return $existing;
        }

        return $this->rotateToken();
    }

    public function rotateToken(): string
    {
        $token = bin2hex(random_bytes(32));
        $this->session->set(self::SESSION_KEY, $token);

        return $token;
    }

    public function validate(?string $submittedToken): bool
    {
        if ($submittedToken === null || $submittedToken === '') {
            return false;
        }

        $expected = $this->session->get(self::SESSION_KEY);
        if (!is_string($expected) || $expected === '') {
            return false;
        }

        return hash_equals($expected, $submittedToken);
    }

    public function validateRequest(Request $request): bool
    {
        $headerToken = $request->header(self::HEADER_NAME);
        if ($headerToken !== null && $headerToken !== '') {
            return $this->validate($headerToken);
        }

        $bodyToken = $request->input(self::FIELD_NAME);

        return is_string($bodyToken) && $this->validate($bodyToken);
    }
}
