<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Logger;
use App\Models\AuditRecorderInterface;
use App\Models\User;
use App\Models\UserRole;
use App\Models\UserStoreInterface;
use PDOException;
use Throwable;

final readonly class UserManagementService
{
    public function __construct(
        private UserStoreInterface $users,
        private PasswordService $passwordService,
        private AuditRecorderInterface $auditLog,
        private Logger $logger,
    ) {
    }

    /**
     * @return list<User>
     */
    public function listUsers(): array
    {
        return $this->users->findAll();
    }

    public function findUser(int $id): ?User
    {
        if ($id <= 0) {
            return null;
        }

        return $this->users->findById($id);
    }

    /**
     * @return array{success: bool, errors: list<string>, userId: ?int}
     */
    public function createUser(
        User $actor,
        string $name,
        string $username,
        string $email,
        string $password,
        string $passwordConfirm,
        string $roleValue,
        bool $isActive,
        string $clientIp,
    ): array {
        $errors = $this->validateBaseFields($name, $username, $email, $roleValue, excludeUserId: null);

        $passwordError = $this->passwordService->validatePolicy($password);
        if ($passwordError !== null) {
            $errors[] = $passwordError;
        }

        if ($password !== $passwordConfirm) {
            $errors[] = 'A confirmação de senha não confere.';
        }

        if ($errors !== []) {
            return ['success' => false, 'errors' => $errors, 'userId' => null];
        }

        $role = UserRole::from($roleValue);
        $hash = $this->passwordService->hash($password);

        try {
            $newId = $this->users->create(
                name: trim($name),
                username: trim($username),
                email: strtolower(trim($email)),
                passwordHash: $hash,
                role: $role,
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return [
                    'success' => false,
                    'errors' => ['Já existe um usuário cadastrado com este login ou e-mail.'],
                    'userId' => null,
                ];
            }

            throw $e;
        }

        $this->safeAudit(
            userId: $actor->id,
            action: 'user.created',
            entityId: (string) $newId,
            details: [
                'username' => trim($username),
                'role' => $role->value,
                'is_active' => $isActive,
            ],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'errors' => [], 'userId' => $newId];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function updateUser(
        User $actor,
        int $targetId,
        string $name,
        string $username,
        string $email,
        string $roleValue,
        bool $isActive,
        string $clientIp,
    ): array {
        $target = $this->users->findById($targetId);
        if ($target === null) {
            return ['success' => false, 'errors' => ['Usuário não encontrado.']];
        }

        if ($actor->id === $target->id) {
            return [
                'success' => false,
                'errors' => ['Para alterar sua própria senha com segurança, utilize a página "Alterar Senha" no topo do painel.'],
            ];
        }

        $errors = $this->validateBaseFields($name, $username, $email, $roleValue, excludeUserId: $targetId);
        $role = UserRole::tryFrom($roleValue);

        if ($actor->id === $target->id) {
            if (!$isActive) {
                $errors[] = 'Você não pode desativar a própria conta logada.';
            }

            if ($role !== null && $role !== UserRole::Admin && $target->role === UserRole::Admin) {
                $errors[] = 'Você não pode rebaixar o próprio perfil de administrador.';
            }
        }

        $isLosingAdminAccess = $target->role === UserRole::Admin
            && $target->isActive
            && ($role !== UserRole::Admin || !$isActive);

        if ($isLosingAdminAccess && $this->users->countActiveAdmins() <= 1) {
            $errors[] = 'Não é possível desativar ou alterar o perfil do último administrador ativo.';
        }

        if ($errors !== [] || $role === null) {
            return ['success' => false, 'errors' => $errors];
        }

        try {
            $this->users->update(
                userId: $target->id,
                name: trim($name),
                username: trim($username),
                email: strtolower(trim($email)),
                role: $role,
                isActive: $isActive,
            );
        } catch (PDOException $e) {
            if ((string) $e->getCode() === '23000') {
                return [
                    'success' => false,
                    'errors' => ['Já existe outro usuário cadastrado com este login ou e-mail.'],
                ];
            }

            throw $e;
        }

        $this->safeAudit(
            userId: $actor->id,
            action: 'user.updated',
            entityId: (string) $target->id,
            details: [
                'username' => trim($username),
                'role' => $role->value,
                'is_active' => $isActive,
            ],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, error: ?string, newStatus: ?bool}
     */
    public function toggleStatus(User $actor, int $targetId, string $clientIp): array
    {
        $target = $this->users->findById($targetId);
        if ($target === null) {
            return ['success' => false, 'error' => 'Usuário não encontrado.', 'newStatus' => null];
        }

        if ($actor->id === $target->id) {
            return [
                'success' => false,
                'error' => 'Você não pode desativar a própria conta logada.',
                'newStatus' => null,
            ];
        }

        $newStatus = !$target->isActive;
        if (!$newStatus && $target->role === UserRole::Admin && $this->users->countActiveAdmins() <= 1) {
            return [
                'success' => false,
                'error' => 'Não é possível desativar o último administrador ativo.',
                'newStatus' => null,
            ];
        }

        $this->users->setActive($target->id, $newStatus);

        $this->safeAudit(
            userId: $actor->id,
            action: $newStatus ? 'user.activated' : 'user.deactivated',
            entityId: (string) $target->id,
            details: ['username' => $target->username, 'is_active' => $newStatus],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null, 'newStatus' => $newStatus];
    }

    /**
     * @return array{success: bool, errors: list<string>}
     */
    public function resetPassword(
        User $actor,
        int $targetId,
        string $newPassword,
        string $confirmPassword,
        string $clientIp,
    ): array {
        $target = $this->users->findById($targetId);
        if ($target === null) {
            return ['success' => false, 'errors' => ['Usuário não encontrado.']];
        }

        if ($actor->id === $target->id) {
            return [
                'success' => false,
                'errors' => ['Para alterar sua própria senha com segurança, utilize a página "Alterar Senha" no topo do painel.'],
            ];
        }

        $errors = [];
        $policyError = $this->passwordService->validatePolicy($newPassword);
        if ($policyError !== null) {
            $errors[] = $policyError;
        }

        if ($newPassword !== $confirmPassword) {
            $errors[] = 'A confirmação da nova senha não confere.';
        }

        if ($errors !== []) {
            return ['success' => false, 'errors' => $errors];
        }

        $hash = $this->passwordService->hash($newPassword);
        $this->users->updatePassword($target->id, $hash);

        $this->safeAudit(
            userId: $actor->id,
            action: 'user.password_reset',
            entityId: (string) $target->id,
            details: ['target_username' => $target->username],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'errors' => []];
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function deleteUser(User $actor, int $targetId, string $clientIp): array
    {
        $target = $this->users->findById($targetId);
        if ($target === null) {
            return ['success' => false, 'error' => 'Usuário não encontrado.'];
        }

        if ($actor->id === $target->id) {
            return ['success' => false, 'error' => 'Você não pode excluir a própria conta logada.'];
        }

        if ($target->role === UserRole::Admin && $target->isActive && $this->users->countActiveAdmins() <= 1) {
            return ['success' => false, 'error' => 'Não é possível excluir o último administrador ativo.'];
        }

        $this->users->delete($target->id);

        $this->safeAudit(
            userId: $actor->id,
            action: 'user.deleted',
            entityId: (string) $target->id,
            details: ['deleted_username' => $target->username, 'role' => $target->role->value],
            ipAddress: $clientIp,
        );

        return ['success' => true, 'error' => null];
    }

    /**
     * @return list<string>
     */
    private function validateBaseFields(
        string $name,
        string $username,
        string $email,
        string $roleValue,
        ?int $excludeUserId,
    ): array {
        $errors = [];

        $trimmedName = trim($name);
        if ($trimmedName === '' || mb_strlen($trimmedName, 'UTF-8') < 2 || mb_strlen($trimmedName, 'UTF-8') > 120) {
            $errors[] = 'Informe um nome válido (entre 2 e 120 caracteres).';
        }

        $trimmedUsername = trim($username);
        if (preg_match('/^[a-zA-Z0-9._-]{3,64}$/', $trimmedUsername) !== 1) {
            $errors[] = 'O login deve conter de 3 a 64 caracteres (letras, números, ponto, traço ou sublinhado).';
        } elseif ($this->users->existsByUsername($trimmedUsername, $excludeUserId)) {
            $errors[] = 'Já existe um usuário cadastrado com este login.';
        }

        $trimmedEmail = strtolower(trim($email));
        if (filter_var($trimmedEmail, FILTER_VALIDATE_EMAIL) === false || strlen($trimmedEmail) > 191) {
            $errors[] = 'Informe um endereço de e-mail válido.';
        } elseif ($this->users->existsByEmail($trimmedEmail, $excludeUserId)) {
            $errors[] = 'Já existe um usuário cadastrado com este e-mail.';
        }

        if (UserRole::tryFrom($roleValue) === null) {
            $errors[] = 'Perfil de usuário inválido.';
        }

        return $errors;
    }

    /**
     * @param array<string, mixed> $details
     */
    private function safeAudit(
        int $userId,
        string $action,
        string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        try {
            $this->auditLog->record($userId, $action, 'user', $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar auditoria de gestão de usuários', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
