<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Third Party Services
    |--------------------------------------------------------------------------
    |
    | This file is for storing the credentials for third party services such
    | as Mailgun, Postmark, AWS and more. This file provides the de facto
    | location for this type of information, allowing packages to have
    | a conventional file to locate the various service credentials.
    |
    */

    'postmark' => [
        'key' => env('POSTMARK_API_KEY'),
    ],

    'resend' => [
        'key' => env('RESEND_API_KEY'),
    ],

    'ses' => [
        'key' => env('AWS_ACCESS_KEY_ID'),
        'secret' => env('AWS_SECRET_ACCESS_KEY'),
        'region' => env('AWS_DEFAULT_REGION', 'us-east-1'),
    ],

    'slack' => [
        'notifications' => [
            'bot_user_oauth_token' => env('SLACK_BOT_USER_OAUTH_TOKEN'),
            'channel' => env('SLACK_BOT_USER_DEFAULT_CHANNEL'),
        ],
    ],

    'github' => [
        'webhook_secret' => env('GITHUB_WEBHOOK_SECRET'),
        'max_webhook_bytes' => (int) env('GITHUB_WEBHOOK_MAX_BYTES', 5242880),
        'delivery_ttl_seconds' => (int) env('GITHUB_WEBHOOK_DELIVERY_TTL', 86400),
        'app_id' => env('GITHUB_APP_ID'),
        'private_key' => env('GITHUB_PRIVATE_KEY'),
    ],

    'gitlab' => [
        'webhook_secret' => env('GITLAB_WEBHOOK_SECRET'),
        'max_webhook_bytes' => (int) env('GITLAB_WEBHOOK_MAX_BYTES', 5242880),
        'delivery_ttl_seconds' => (int) env('GITLAB_WEBHOOK_DELIVERY_TTL', 86400),
    ],

    'agent_engine' => [
        'url' => env('AGENT_ENGINE_URL', 'http://127.0.0.1:8080'),
        'api_token' => env('AGENT_ENGINE_API_TOKEN'),
    ],

    'auditcortex' => [
        'allow_simulation' => filter_var(
            env('AUDITCORTEX_ALLOW_SIMULATION', env('APP_ENV', 'local') !== 'production'),
            FILTER_VALIDATE_BOOLEAN
        ),
    ],

];
