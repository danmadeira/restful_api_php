<?php

declare(strict_types=1);

namespace App\Services;

use App\Core\Csrf;
use App\Core\Logger;
use App\Core\Session;
use App\Models\AuditLogRepository;
use App\Models\User;
use App\Models\UserRepository;
use Throwable;

final readonly class AuthService implements AuthProviderInterface
{
    private const string SESSION_USER_ID_KEY = '_auth_user_id';
    private const string DUMMY_ARGON2ID_HASH = '$argon2id$v=19$m=65536,t=4,p=1$KpMLTWbEL1Ip4PJ6B4Nqdg$ZQuSCisewq/zA4742Wf2lBfM+8Fz0IroiJIj7dtfNRY';
    private const string DUMMY_BCRYPT_HASH = '$2y$10$usesomesillystringfore7hnbRJHxXVLeakoG8K30oukPsA.ztMG';

    public function __construct(
        private Session $session,
        private Csrf $csrf,
        private UserRepository $userRepository,
        private PasswordService $passwordService,
        private AuditLogRepository $auditLogRepository,
        private Logger $logger,
    ) {
    }

    /**
     * @return array{success: bool, error: ?string, user: ?User}
     */
    public function attemptLogin(string $login, string $password, string $clientIp): array
    {
        $trimmedLogin = trim($login);
        if ($trimmedLogin === '' || $password === '') {
            return [
                'success' => false,
                'error' => 'Informe usuário/e-mail e senha.',
                'user' => null,
            ];
        }

        $user = $this->userRepository->findByLogin($trimmedLogin);
        $dummyHash = defined('PASSWORD_ARGON2ID') ? self::DUMMY_ARGON2ID_HASH : self::DUMMY_BCRYPT_HASH;
        $hashToVerify = $user !== null ? $user->passwordHash : $dummyHash;
        $passwordMatches = $this->passwordService->verify($password, $hashToVerify);

        if ($user === null || !$passwordMatches) {
            $this->logger->warning('Tentativa de login inválida', [
                'login' => $trimmedLogin,
                'ip' => $clientIp,
            ]);

            return [
                'success' => false,
                'error' => 'Credenciais inválidas.',
                'user' => null,
            ];
        }

        if (!$user->isActive) {
            $this->logger->warning('Tentativa de login de usuário inativo', [
                'user_id' => $user->id,
                'ip' => $clientIp,
            ]);

            return [
                'success' => false,
                'error' => 'Esta conta está desativada. Contate um administrador.',
                'user' => null,
            ];
        }

        if ($this->passwordService->needsRehash($user->passwordHash)) {
            $this->userRepository->updatePassword($user->id, $this->passwordService->hash($password));
        }

        $this->session->regenerate();
        $this->session->set(self::SESSION_USER_ID_KEY, $user->id);
        $this->csrf->rotateToken();

        $this->safeAuditRecord($user->id, 'auth.login', 'user', (string) $user->id, [], $clientIp);

        return [
            'success' => true,
            'error' => null,
            'user' => $user,
        ];
    }

    /**
     * Retorna o usuário autenticado validado em tempo real no banco (is_active e role atual).
     */
    public function currentUser(): ?User
    {
        $userId = $this->session->get(self::SESSION_USER_ID_KEY);
        if (!is_int($userId) || $userId <= 0) {
            return null;
        }

        $user = $this->userRepository->findById($userId);
        if ($user === null || !$user->isActive) {
            $this->session->destroy();
            return null;
        }

        return $user;
    }

    /**
     * @return array{success: bool, error: ?string}
     */
    public function changeOwnPassword(
        User $user,
        string $currentPassword,
        string $newPassword,
        string $confirmPassword,
        string $clientIp,
    ): array {
        if (!$this->passwordService->verify($currentPassword, $user->passwordHash)) {
            return [
                'success' => false,
                'error' => 'A senha atual informada está incorreta.',
            ];
        }

        $policyError = $this->passwordService->validatePolicy($newPassword);
        if ($policyError !== null) {
            return [
                'success' => false,
                'error' => $policyError,
            ];
        }

        if ($newPassword !== $confirmPassword) {
            return [
                'success' => false,
                'error' => 'A confirmação da nova senha não confere.',
            ];
        }

        if ($currentPassword === $newPassword) {
            return [
                'success' => false,
                'error' => 'A nova senha deve ser diferente da senha atual.',
            ];
        }

        $newHash = $this->passwordService->hash($newPassword);
        $this->userRepository->updatePassword($user->id, $newHash);

        $this->session->regenerate();
        $this->csrf->rotateToken();

        $this->safeAuditRecord($user->id, 'auth.password_changed', 'user', (string) $user->id, [], $clientIp);

        return ['success' => true, 'error' => null];
    }

    public function logout(string $clientIp): void
    {
        $userId = $this->session->get(self::SESSION_USER_ID_KEY);
        if (is_int($userId) && $userId > 0) {
            $this->safeAuditRecord($userId, 'auth.logout', 'user', (string) $userId, [], $clientIp);
        }

        $this->session->destroy();
    }

    /**
     * @param array<string, mixed> $details
     */
    private function safeAuditRecord(
        ?int $userId,
        string $action,
        string $entityType,
        ?string $entityId,
        array $details,
        string $ipAddress,
    ): void {
        try {
            $this->auditLogRepository->record($userId, $action, $entityType, $entityId, $details, $ipAddress);
        } catch (Throwable $e) {
            $this->logger->warning('Falha ao gravar log de auditoria', [
                'action' => $action,
                'error' => $e->getMessage(),
            ]);
        }
    }
}
