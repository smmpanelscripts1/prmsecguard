<?php

namespace PrmSecGuard;

use Illuminate\Database\Eloquent\Model;
use Pterodactyl\Models\DatabaseHost;
use Pterodactyl\Models\Egg;
use Pterodactyl\Models\EggVariable;
use Pterodactyl\Models\Location;
use Pterodactyl\Models\Nest;
use Pterodactyl\Models\Node;
use Pterodactyl\Models\Server;
use Pterodactyl\Models\User;
use Throwable;

/**
 * Audit Admin CP / model mutations that Pterodactyl activity_logs skip
 * (server create/delete, node/egg/nest/settings-ish infra).
 */
class AdminAudit
{
    private static bool $booted = false;

    /** @var list<string> */
    private const REDACT = [
        'password', 'password_confirmation', 'token', 'secret', 'daemon_token',
        'daemon_token_id', 'remember_token', 'sshpass', 'ssh_pass',
    ];

    public static function boot(): void
    {
        if (self::$booted) {
            return;
        }
        self::$booted = true;

        try {
            $map = [
                Server::class => 'server',
                Node::class => 'node',
                Nest::class => 'nest',
                Egg::class => 'egg',
                EggVariable::class => 'egg_variable',
                Location::class => 'location',
                DatabaseHost::class => 'database_host',
                User::class => 'user',
            ];

            foreach ($map as $class => $entity) {
                if (!class_exists($class)) {
                    continue;
                }
                $class::created(static function (Model $model) use ($entity) {
                    // User create already goes to activity via UserCreationService
                    if ($entity === 'user') {
                        return;
                    }
                    self::record($entity, 'create', $model);
                });
                $class::updated(static function (Model $model) use ($entity) {
                    self::record($entity, 'update', $model);
                });
                $class::deleted(static function (Model $model) use ($entity) {
                    self::record($entity, 'delete', $model);
                });
            }
        } catch (Throwable $e) {
        }
    }

    private static function record(string $entity, string $action, Model $model): void
    {
        try {
            $cfg = Settings::get();
            if (empty($cfg['enabled']) || empty($cfg['admin_audit']['enabled'])) {
                return;
            }

            $changes = [];
            if ($action === 'update') {
                $dirty = $model->getDirty();
                if ($dirty === []) {
                    return;
                }
                foreach ($dirty as $k => $new) {
                    $changes[$k] = [
                        'old' => self::redactValue($k, $model->getOriginal($k)),
                        'new' => self::redactValue($k, $new),
                    ];
                }
            } elseif ($action === 'create') {
                foreach ($model->getAttributes() as $k => $v) {
                    if (in_array(strtolower($k), ['created_at', 'updated_at'], true)) {
                        continue;
                    }
                    $changes[$k] = self::redactValue($k, $v);
                }
            } else {
                $changes['id'] = $model->getKey();
                if (isset($model->name)) {
                    $changes['name'] = $model->name;
                }
                if (isset($model->email)) {
                    $changes['email'] = $model->email;
                }
                if (isset($model->uuid)) {
                    $changes['uuid'] = $model->uuid;
                }
            }

            $label = self::labelFor($entity, $model);

            self::write([
                'action' => $action,
                'entity' => $entity,
                'entity_id' => $model->getKey(),
                'label' => $label,
                'changes' => $changes,
                'meta' => [
                    'uuid' => $model->uuid ?? null,
                    'uuid_short' => $model->uuidShort ?? null,
                ],
            ]);
        } catch (Throwable $e) {
        }
    }

    /**
     * @param array<string,mixed> $payload
     */
    private static function write(array $payload): void
    {
        $actor = null;
        $actorId = null;
        $actorLabel = '';
        try {
            if (function_exists('auth') && auth()->check()) {
                $actor = auth()->user();
                $actorId = $actor->id ?? null;
                $actorLabel = (string) ($actor->username ?? $actor->email ?? $actorId);
            }
        } catch (Throwable $e) {
        }

        $ip = '';
        try {
            if (function_exists('request') && request()) {
                $ip = (string) request()->ip();
            }
        } catch (Throwable $e) {
        }

        AdminAuditStore::append([
            'ts' => time(),
            'action' => $payload['action'],
            'entity' => $payload['entity'],
            'entity_id' => $payload['entity_id'],
            'label' => $payload['label'],
            'actor_id' => $actorId,
            'actor' => $actorLabel,
            'ip' => $ip,
            'changes' => $payload['changes'] ?? [],
            'meta' => $payload['meta'] ?? [],
        ]);

        // High-signal admin ops also as SecGuard alert (info) for visibility
        $action = (string) $payload['action'];
        $entity = (string) $payload['entity'];
        if (in_array($entity, ['server', 'node', 'egg', 'nest', 'user'], true)
            && in_array($action, ['create', 'delete'], true)) {
            AlertStore::append([
                'ts' => time(),
                'rule' => 'admin_audit',
                'severity' => $action === 'delete' ? 'high' : 'medium',
                'title' => 'Admin: ' . $entity . ' ' . $action,
                'detail' => trim((string) $payload['label'] . ' · ' . $actorLabel . ($ip !== '' ? ' · ' . $ip : '')),
                'event' => 'admin:' . $entity . '.' . $action,
                'ip' => $ip,
                'actor_id' => $actorId,
                'server_id' => $entity === 'server' ? $payload['entity_id'] : null,
                'fingerprint' => '', // always record
                'meta' => [
                    'kind' => 'admin',
                    'entity' => $entity,
                    'action' => $action,
                    'label' => $payload['label'],
                ],
            ]);
        }
    }

    private static function labelFor(string $entity, Model $model): string
    {
        return match ($entity) {
            'server' => (string) ($model->name ?? $model->uuidShort ?? $model->getKey()),
            'node' => (string) ($model->name ?? $model->fqdn ?? $model->getKey()),
            'nest', 'egg', 'location' => (string) ($model->name ?? $model->getKey()),
            'egg_variable' => (string) ($model->name ?? $model->env_variable ?? $model->getKey()),
            'database_host' => (string) ($model->name ?? $model->host ?? $model->getKey()),
            'user' => (string) ($model->email ?? $model->username ?? $model->getKey()),
            default => (string) $model->getKey(),
        };
    }

    private static function redactValue(string $key, mixed $value): mixed
    {
        $lk = strtolower($key);
        foreach (self::REDACT as $r) {
            if ($lk === $r || str_contains($lk, $r)) {
                return '[redacted]';
            }
        }
        if (is_string($value) && strlen($value) > 500) {
            return substr($value, 0, 500) . '…';
        }

        return $value;
    }
}
