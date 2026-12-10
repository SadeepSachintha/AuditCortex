<?php

namespace App\Services;

use App\Jobs\AnalyzePullRequestJob;
use App\Models\PullRequest;
use App\Models\Repository;
use App\Models\ReviewSession;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;

class GitLabWebhookService
{
    /**
     * Verify GitLab Secret Token (fail-closed).
     */
    public function verifyGitLabToken(?string $tokenHeader, ?string $secret): bool
    {
        if (empty($secret) || empty($tokenHeader)) {
            return false;
        }

        return hash_equals($secret, $tokenHeader);
    }

    public function isValidGitLabPath(?string $path): bool
    {
        if (empty($path) || str_contains($path, '..')) {
            return false;
        }
        return preg_match('/^[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)+$/', $path) === 1;
    }

    public function isValidGitRef(?string $ref): bool
    {
        if (empty($ref) || str_starts_with($ref, '-') || str_contains($ref, '..') || str_contains($ref, '@{') || str_ends_with($ref, '.lock')) {
            return false;
        }
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,254}$/', $ref) === 1;
    }

    public function sanitizeHttpsUrl(?string $url): ?string
    {
        if (empty($url) || !filter_var($url, FILTER_VALIDATE_URL)) {
            return null;
        }
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        return $scheme === 'https' ? $url : null;
    }

    /**
     * Handle GitLab Merge Request Hook.
     */
    public function handleMergeRequestEvent(array $payload): ?ReviewSession
    {
        $objectKind = $payload['object_kind'] ?? '';
        if ($objectKind !== 'merge_request') {
            return null;
        }

        $attr = $payload['object_attributes'] ?? [];
        $action = $attr['action'] ?? 'open';

        if (!in_array($action, ['open', 'update', 'reopen'])) {
            return null;
        }

        $project = $payload['project'] ?? [];
        if (empty($project) || empty($attr)) {
            return null;
        }

        $repoFullName = $project['path_with_namespace'] ?? null;
        if (!$this->isValidGitLabPath(is_string($repoFullName) ? $repoFullName : null)) {
            Log::warning('Rejected GitLab webhook with invalid project path_with_namespace.');
            return null;
        }

        $parts = explode('/', $repoFullName);
        $owner = $parts[0];
        $name = end($parts) ?: $repoFullName;

        $defaultBranch = $project['default_branch'] ?? 'main';
        if (!$this->isValidGitRef(is_string($defaultBranch) ? $defaultBranch : null)) {
            $defaultBranch = 'main';
        }

        $sourceBranch = $attr['source_branch'] ?? 'feature';
        if (!$this->isValidGitRef(is_string($sourceBranch) ? $sourceBranch : null)) {
            $sourceBranch = 'feature';
        }

        $targetBranch = $attr['target_branch'] ?? 'main';
        if (!$this->isValidGitRef(is_string($targetBranch) ? $targetBranch : null)) {
            $targetBranch = 'main';
        }

        // 1. Create or update Repository
        $repository = Repository::firstOrCreate(
            ['repo_full_name' => $repoFullName],
            [
                'provider' => 'gitlab',
                'name' => $name,
                'owner' => $owner,
                'default_branch' => $defaultBranch,
                'is_active' => true,
            ]
        );

        // 2. Create or update PullRequest (representing Merge Request)
        $iid = (int) ($attr['iid'] ?? 1);
        $pr = PullRequest::updateOrCreate(
            [
                'repository_id' => $repository->id,
                'pr_number' => $iid,
            ],
            [
                'title' => $attr['title'] ?? "GitLab MR #{$iid}",
                'description' => $attr['description'] ?? '',
                'head_branch' => $sourceBranch,
                'base_branch' => $targetBranch,
                'head_sha' => $attr['last_commit']['id'] ?? ($attr['source']['commit_id'] ?? Str::random(40)),
                'author_username' => $payload['user']['username'] ?? 'developer',
                'author_avatar_url' => $this->sanitizeHttpsUrl($payload['user']['avatar_url'] ?? null),
                'status' => 'open',
                'diff_url' => $this->sanitizeHttpsUrl($attr['url'] ?? null),
            ]
        );

        // 3. Create Review Session
        $session = ReviewSession::create([
            'pull_request_id' => $pr->id,
            'session_uuid' => (string) Str::uuid(),
            'status' => 'queued',
            'started_at' => now(),
        ]);

        // 4. Dispatch Analysis Job
        AnalyzePullRequestJob::dispatch($session->id, [], $pr->raw_diff);

        Log::info("AuditCortex GitLab MR review queued for {$repoFullName} !{$iid} (Session: {$session->session_uuid})");

        return $session;
    }
}
