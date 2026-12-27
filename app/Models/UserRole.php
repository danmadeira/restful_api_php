<?php

declare(strict_types=1);

namespace App\Models;

enum UserRole: string
{
    case Admin = 'admin';
    case Developer = 'developer';
    case Viewer = 'viewer';

    public function label(): string
    {
        return match ($this) {
            self::Admin => 'Administrador',
            self::Developer => 'Desenvolvedor',
            self::Viewer => 'Visualizador',
        };
    }

    public function canManageUsers(): bool
    {
        return $this === self::Admin;
    }

    public function canManageEndpoints(): bool
    {
        return $this === self::Admin || $this === self::Developer;
    }

    public function canUseApiTester(): bool
    {
        return $this === self::Admin || $this === self::Developer;
    }

    public function canManageDatabases(): bool
    {
        return $this === self::Admin || $this === self::Developer;
    }

    public function canManageOAuth(): bool
    {
        return $this === self::Admin || $this === self::Developer;
    }

    public function canManageSettings(): bool
    {
        return $this === self::Admin;
    }

    public function canViewAuditLogs(): bool
    {
        return $this === self::Admin;
    }

    public function canViewErrorLogs(): bool
    {
        return $this === self::Admin;
    }

    public function canUseSqlExecutor(): bool
    {
        return $this === self::Admin;
    }
}
