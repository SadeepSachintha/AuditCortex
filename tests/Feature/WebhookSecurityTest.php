<?php

namespace Tests\Feature;

use App\Models\Repository;
use App\Services\NotificationService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Str;
use Tests\TestCase;

class WebhookSecurityTest extends TestCase
{
    use RefreshDatabase;

    public function test_github_webhook_fails_closed_without_secret(): void
    {
        config(['services.github.webhook_secret' => null]);

        $response = $this->postJson('/api/webhooks/github', ['zen' => 'Keep it logically awesome.'], [
            'X-GitHub-Event' => 'ping',
            'X-GitHub-Delivery' => (string) Str::uuid(),
            'X-Hub-Signature-256' => 'sha256=' . str_repeat('a', 64),
        ]);

        $response->assertStatus(401);
    }

    public function test_github_webhook_rejects_missing_or_invalid_delivery_uuid(): void
    {
        config(['services.github.webhook_secret' => 'test-secret']);

        $response = $this->postJson('/api/webhooks/github', ['zen' => 'test'], [
            'X-GitHub-Event' => 'ping',
            'X-GitHub-Delivery' => 'not-a-valid-uuid',
        ]);

        $response->assertStatus(400);
    }

    public function test_github_webhook_enforces_hmac_and_replay_protection(): void
    {
        $secret = 'test-webhook-secret-123456';
        config(['services.github.webhook_secret' => $secret]);

        $payload = json_encode(['zen' => 'AuditCortex']);
        $sig = 'sha256=' . hash_hmac('sha256', $payload, $secret);
        $deliveryId = (string) Str::uuid();

        $first = $this->call('POST', '/api/webhooks/github', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_GITHUB_EVENT' => 'ping',
            'HTTP_X_GITHUB_DELIVERY' => $deliveryId,
            'HTTP_X_HUB_SIGNATURE_256' => $sig,
        ], $payload);

        $first->assertStatus(200);

        $replay = $this->call('POST', '/api/webhooks/github', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_GITHUB_EVENT' => 'ping',
            'HTTP_X_GITHUB_DELIVERY' => $deliveryId,
            'HTTP_X_HUB_SIGNATURE_256' => $sig,
        ], $payload);

        $replay->assertStatus(409);
    }

    public function test_github_webhook_rejects_oversized_payload(): void
    {
        config(['services.github.webhook_secret' => 'test-secret']);
        config(['services.github.max_webhook_bytes' => 100]);

        $payload = json_encode(['data' => str_repeat('A', 200)]);
        $sig = 'sha256=' . hash_hmac('sha256', $payload, 'test-secret');

        $response = $this->call('POST', '/api/webhooks/github', [], [], [], [
            'CONTENT_TYPE' => 'application/json',
            'HTTP_X_GITHUB_EVENT' => 'ping',
            'HTTP_X_GITHUB_DELIVERY' => (string) Str::uuid(),
            'HTTP_X_HUB_SIGNATURE_256' => $sig,
        ], $payload);

        $response->assertStatus(413);
    }

    public function test_repository_hides_credentials_in_array_serialization(): void
    {
        $repo = new Repository([
            'repo_full_name' => 'enterprise/demo',
            'webhook_secret' => 'secret-hmac',
            'access_token' => 'ghp_secret_token',
        ]);

        $serialized = $repo->toArray();
        $this->assertArrayNotHasKey('webhook_secret', $serialized);
        $this->assertArrayNotHasKey('access_token', $serialized);
    }

    public function test_notification_service_blocks_ssrf_targets(): void
    {
        $notifier = new NotificationService();

        $this->assertFalse($notifier->validateWebhookUrl('http://127.0.0.1:11434/api/tags', 'slack'));
        $this->assertFalse($notifier->validateWebhookUrl('http://169.254.169.254/latest/meta-data/', 'slack'));
        $this->assertFalse($notifier->validateWebhookUrl('https://evil.example.com/webhook', 'slack'));
        $this->assertFalse($notifier->validateWebhookUrl('http://hooks.slack.com/services/T00/B00/XXX', 'slack'));
    }
}
