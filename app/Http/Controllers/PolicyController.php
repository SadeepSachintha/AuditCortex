<?php

namespace App\Http\Controllers;

use App\Models\PullRequest;
use App\Models\Repository;
use App\Services\NotificationService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;

class PolicyController extends Controller
{
    public function getPolicy(int $repoId): JsonResponse
    {
        $repo = Repository::findOrFail($repoId);
        $policy = $repo->settings['security_policy'] ?? [
            'min_security_score' => 80,
            'fail_on' => ['CRITICAL', 'HIGH'],
            'max_critical_allowed' => 0,
            'ignore_paths' => ['tests/**', 'spec/**', 'fixtures/**', 'mocks/**'],
            'enforce_sarif_export' => true,
            'slack_webhook_url' => '',
            'custom_rules' => [
                [
                    'id' => 'CORP-POL-001',
                    'name' => 'Strict Parameterized Queries Only',
                    'severity' => 'CRITICAL',
                    'description' => 'Enterprise policy forbids raw query interpolation without prepared statement binding.'
                ],
                [
                    'id' => 'CORP-POL-002',
                    'name' => 'Disallow Shell Execution in Web Endpoints',
                    'severity' => 'CRITICAL',
                    'description' => 'Direct shell invocation (os.system, exec, shell_exec) is strictly prohibited in web endpoints.'
                ]
            ]
        ];

        return response()->json([
            'repository' => $repo->repo_full_name,
            'policy' => $policy,
        ]);
    }

    public function updatePolicy(Request $request, int $repoId, NotificationService $notifier): JsonResponse
    {
        $repo = Repository::findOrFail($repoId);
        $settings = $repo->settings ?? [];

        $minScore = max(0, min(100, (int) $request->input('min_security_score', 80)));
        $maxCritical = max(0, min(100, (int) $request->input('max_critical_allowed', 0)));

        $allowedSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
        $rawFailOn = $request->input('fail_on', ['CRITICAL', 'HIGH']);
        $failOn = is_array($rawFailOn)
            ? array_values(array_intersect($allowedSeverities, array_map('strval', $rawFailOn)))
            : ['CRITICAL', 'HIGH'];

        $rawIgnore = $request->input('ignore_paths', ['tests/**', 'spec/**']);
        $ignorePaths = is_array($rawIgnore)
            ? array_values(array_filter(array_map('strval', $rawIgnore), fn (string $p) => $p !== '' && !preg_match('/[\r\n\0]/', $p)))
            : ['tests/**', 'spec/**'];

        $slackUrl = trim((string) $request->input('slack_webhook_url', ''));
        if ($slackUrl !== '' && !$notifier->validateWebhookUrl($slackUrl, 'slack')) {
            return response()->json([
                'error' => 'Invalid Slack webhook URL. Must be https://hooks.slack.com/... and pass SSRF checks.',
            ], 422);
        }

        $rawRules = $request->input('custom_rules', []);
        $customRules = [];
        if (is_array($rawRules)) {
            foreach ($rawRules as $rule) {
                if (!is_array($rule)) {
                    continue;
                }
                $sev = strtoupper((string) ($rule['severity'] ?? 'HIGH'));
                if (!in_array($sev, $allowedSeverities, true)) {
                    $sev = 'HIGH';
                }
                $customRules[] = [
                    'id' => preg_replace('/[^A-Za-z0-9._-]/', '', (string) ($rule['id'] ?? 'RULE')),
                    'name' => preg_replace('/[\r\n\0]/', ' ', (string) ($rule['name'] ?? 'Custom Rule')),
                    'severity' => $sev,
                    'description' => preg_replace('/[\r\n\0]/', ' ', (string) ($rule['description'] ?? '')),
                ];
            }
        }

        $policy = [
            'min_security_score' => $minScore,
            'fail_on' => $failOn,
            'max_critical_allowed' => $maxCritical,
            'ignore_paths' => $ignorePaths,
            'enforce_sarif_export' => (bool) $request->input('enforce_sarif_export', true),
            'slack_webhook_url' => $slackUrl,
            'custom_rules' => $customRules,
        ];

        $settings['security_policy'] = $policy;
        $repo->update(['settings' => $settings]);

        return response()->json([
            'message' => 'Organization security policy updated successfully.',
            'policy' => $policy,
        ]);
    }

    public function downloadYaml(int $repoId): Response
    {
        $repo = Repository::findOrFail($repoId);
        $policy = $repo->settings['security_policy'] ?? [
            'min_security_score' => 80,
            'fail_on' => ['CRITICAL', 'HIGH'],
            'max_critical_allowed' => 0,
            'ignore_paths' => ['tests/**', 'spec/**'],
            'enforce_sarif_export' => true,
        ];

        $safeRepoName = preg_replace('/[\r\n\0]/', '', (string) $repo->repo_full_name);

        $yaml = "# ==========================================================\n";
        $yaml .= "# AuditCortex Enterprise Security Policy: .auditcortex.yml\n";
        $yaml .= "# Repository: {$safeRepoName}\n";
        $yaml .= "# Generated: " . now()->toIso8601String() . "\n";
        $yaml .= "# ==========================================================\n\n";

        $yaml .= "version: \"1.0\"\n";
        $yaml .= "gate:\n";
        $yaml .= "  min_security_score: " . (int) ($policy['min_security_score'] ?? 80) . "\n";
        $yaml .= "  max_critical_allowed: " . (int) ($policy['max_critical_allowed'] ?? 0) . "\n";
        $yaml .= "  fail_on:\n";
        foreach (($policy['fail_on'] ?? ['CRITICAL', 'HIGH']) as $sev) {
            $yaml .= "    - " . json_encode((string) $sev, JSON_UNESCAPED_SLASHES) . "\n";
        }
        $yaml .= "  enforce_sarif_export: " . (($policy['enforce_sarif_export'] ?? true) ? "true" : "false") . "\n\n";

        $yaml .= "ignore_paths:\n";
        foreach (($policy['ignore_paths'] ?? ['tests/**', 'spec/**']) as $p) {
            $yaml .= "  - " . json_encode((string) $p, JSON_UNESCAPED_SLASHES) . "\n";
        }

        $yaml .= "\ncustom_rules:\n";
        foreach (($policy['custom_rules'] ?? []) as $rule) {
            $yaml .= "  - id: " . json_encode((string) ($rule['id'] ?? ''), JSON_UNESCAPED_SLASHES) . "\n";
            $yaml .= "    name: " . json_encode((string) ($rule['name'] ?? ''), JSON_UNESCAPED_SLASHES) . "\n";
            $yaml .= "    severity: " . json_encode((string) ($rule['severity'] ?? ''), JSON_UNESCAPED_SLASHES) . "\n";
            $yaml .= "    description: " . json_encode((string) ($rule['description'] ?? ''), JSON_UNESCAPED_SLASHES) . "\n";
        }

        return response($yaml, 200, [
            'Content-Type' => 'text/yaml',
            'Content-Disposition' => 'attachment; filename=".auditcortex.yml"',
            'X-Content-Type-Options' => 'nosniff',
        ]);
    }

    public function testNotification(Request $request, int $prId, NotificationService $notifier): JsonResponse
    {
        $pr = PullRequest::with(['repository', 'latestReviewSession.patches'])->findOrFail($prId);
        $session = $pr->latestReviewSession;

        if (!$session) {
            return response()->json(['error' => 'No active review session found to generate notification.'], 422);
        }

        $webhookUrl = trim((string) $request->input('webhook_url', ''));
        $channel = $request->input('channel', 'slack') === 'teams' ? 'teams' : 'slack';

        if ($webhookUrl !== '' && !$notifier->validateWebhookUrl($webhookUrl, $channel)) {
            return response()->json([
                'error' => 'Webhook URL rejected by SSRF allowlist policy.',
            ], 422);
        }

        $targetUrl = $webhookUrl !== '' ? $webhookUrl : null;
        if ($channel === 'teams') {
            $res = $notifier->sendTeamsAlert($pr, $session, $targetUrl);
        } else {
            $res = $notifier->sendSlackAlert($pr, $session, $targetUrl);
        }

        return response()->json([
            'message' => "Security alert notification dispatched ({$channel})!",
            'result' => $res,
        ]);
    }
}
