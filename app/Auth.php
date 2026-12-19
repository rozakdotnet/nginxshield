<?php
declare(strict_types=1);

final class Auth
{
    public static function start(array $config): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            return;
        }
        session_name((string) ($config['app']['session_name'] ?? 'nginxshield_session'));
        session_set_cookie_params([
            'httponly' => true,
            'secure' => (bool) ($config['app']['session_secure'] ?? true),
            'samesite' => 'Strict',
            'path' => '/',
        ]);
        session_start();
    }

    public static function authenticated(): bool
    {
        return !empty($_SESSION['nginxshield_authenticated']);
    }

    public static function login(string $password, array $config): bool
    {
        $hash = (string) ($config['app']['password_hash'] ?? '');
        if ($hash === '' || !password_verify($password, $hash)) {
            return false;
        }
        session_regenerate_id(true);
        $_SESSION['nginxshield_authenticated'] = true;
        $_SESSION['nginxshield_login_at'] = time();
        return true;
    }

    public static function logout(): void
    {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $params = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $params['path'], '', $params['secure'], $params['httponly']);
        }
        session_destroy();
    }
}
