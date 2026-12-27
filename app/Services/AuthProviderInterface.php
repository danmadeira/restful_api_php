<?php

declare(strict_types=1);

namespace App\Services;

use App\Models\User;

interface AuthProviderInterface
{
    public function currentUser(): ?User;
}
