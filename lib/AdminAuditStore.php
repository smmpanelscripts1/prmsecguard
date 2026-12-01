<?php

namespace PrmSecGuard;

class AdminAuditStore
{
    public const MAX_ROWS = 5000;

    public static function path(): string
    {
        $env = trim((string) env('PRMSECGUARD_ADMIN_AUDIT', getenv('PRMSECGUARD_ADMIN_AUDIT') ?: ''));
        if ($env !== '') {
            return $env;
        }

        $candidates = [
            '/app/var/prmsecguard/admin-audit.jsonl',
            function_exists('storage_path') ? storage_path('app/prmsecguard/admin-audit.jsonl') : '',
            sys_get_temp_dir() . '/prmsecguard-admin-audit.jsonl',
        ];

        foreach ($candidates as $path) {
            if ($path === '') {
                continue;
            }
            $dir = dirname($path);
            if (is_dir($dir) || @mkdir($dir, 0775, true)) {
                return $path;
            }
        }

        return sys_get_temp_dir() . '/prmsecguard-admin-audit.jsonl';
    }

    public static function append(array $row): ?array
    {
        $path = self::path();
        $dir = dirname($path);
        if (!is_dir($dir) && !@mkdir($dir, 0775, true)) {
            return null;
        }

        $entry = [
            'id' => bin2hex(random_bytes(8)),
            'ts' => (int) ($row['ts'] ?? time()),
            'action' => (string) ($row['action'] ?? ''),
            'entity' => (string) ($row['entity'] ?? ''),
            'entity_id' => $row['entity_id'] ?? null,
            'label' => (string) ($row['label'] ?? ''),
            'actor_id' => $row['actor_id'] ?? null,
            'actor' => (string) ($row['actor'] ?? ''),
            'ip' => (string) ($row['ip'] ?? ''),
            'changes' => is_array($row['changes'] ?? null) ? $row['changes'] : [],
            'meta' => is_array($row['meta'] ?? null) ? $row['meta'] : [],
        ];

        $fh = @fopen($path, 'ab');
        if ($fh === false) {
            return null;
        }
        try {
            fwrite($fh, json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n");
            fflush($fh);
        } finally {
            fclose($fh);
        }

        self::trim();

        return $entry;
    }

    /** @return list<array<string,mixed>> */
    public static function list(int $limit = 100): array
    {
        $path = self::path();
        if (!is_file($path)) {
            return [];
        }
        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        $out = [];
        for ($i = count($lines) - 1; $i >= 0 && count($out) < $limit; $i--) {
            $decoded = json_decode((string) $lines[$i], true);
            if (is_array($decoded)) {
                $out[] = $decoded;
            }
        }

        return $out;
    }

    private static function trim(): void
    {
        $path = self::path();
        if (!is_file($path)) {
            return;
        }
        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) ?: [];
        if (count($lines) <= self::MAX_ROWS) {
            return;
        }
        $keep = array_slice($lines, -self::MAX_ROWS);
        @file_put_contents($path, implode("\n", $keep) . "\n", LOCK_EX);
    }
}
