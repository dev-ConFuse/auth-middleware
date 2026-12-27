/**
 * ConFuse Auth Middleware - Configuration
 *
 * Loads environment variables with validation. Env policy (see
 * .cline/rules/env-policy.md): every value comes from env — required values
 * fail fast at boot naming the missing variable, optional-by-design values
 * stay `undefined` (absence means "feature off", never a literal fallback).
 *
 * Load order (later wins): `.map.env` (non-secret → AKS ConfigMap) →
 * `.secret.env` (secrets → AKS Secret) → `.env.local` (developer overrides).
 */

import { config as dotenvConfig } from 'dotenv';
import path from 'path';

interface Auth0Config {
    domain: string;
    issuer: string;
    audience: string;
    jwksUri: string;
    /** JWKS fetch timeout in ms (tuning — env-only, see .cline/rules/env-policy.md). */
    jwksTimeoutMs: number;
    /** JWKS fetch attempts before surfacing Auth0UnavailableError. */
    jwksRetries: number;
    /** Base backoff delay in ms between JWKS fetch attempts. */
    jwksRetryDelayMs: number;
    clientId?: string;
    clientSecret?: string;
    managementDomain?: string;
}

// Load .map.env first, then .secret.env (with override), then .env.local
dotenvConfig({ path: path.resolve(process.cwd(), '.map.env') });
// .secret.env overrides defaults (override: true ensures secrets win over .map.env)
dotenvConfig({ path: path.resolve(process.cwd(), '.secret.env'), override: true });
// .env.local allows local developer overrides on top of everything
dotenvConfig({ path: path.resolve(process.cwd(), '.env.local'), override: true });

interface OAuthProviderConfig {
    clientId?: string;
    clientSecret?: string;
    redirectUri?: string;
}

interface Config {
    port: number;
    nodeEnv: string;
    auth0: Auth0Config;

    tokenCacheTtlSeconds: number;
    /** Transient DB-failure retry attempts (see infra/db.ts withDbRetry). */
    dbRetryAttempts: number;
    /** Base backoff delay in ms between DB retry attempts. */
    dbRetryDelayMs: number;
    /** pg connect timeout in ms — fails fast so retries can kick in. */
    dbConnectTimeoutMs: number;
    /** Upper bound in ms for the /health DB probe (see infra/db.ts). */
    dbHealthTimeoutMs: number;
    databaseUrl: string;
    corsOrigins: string[];

    frontendUrl: string;
    grpcPort: number;
    internalApiKey: string;

    // JWT secret for email/password session tokens
    jwtSecret: string;

    // FalkorDB configuration
    falkordbHost: string;
    falkordbPort: number;
    falkordbUsername: string;
    falkordbPassword: string;
    /** Vector index dimensionality — must match the embedding pipeline output (2048). */
    embeddingDimension: number;

    // Direct OAuth provider configs (non-Auth0 flows)
    github: OAuthProviderConfig;
    slack: OAuthProviderConfig;
    notion: OAuthProviderConfig;
    gitlab: OAuthProviderConfig;
    bitbucket: OAuthProviderConfig;
    microsoft: OAuthProviderConfig & { tenantId?: string };
    google: OAuthProviderConfig;
    dropbox: OAuthProviderConfig;
}


function requireEnv(name: string): string {
    const value = process.env[name];
    if (!value) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value;
}

/** First present env var of the given names (all env — no literal fallback). */
function requireEnvAny(names: string[]): string {
    for (const name of names) {
        const value = process.env[name];
        if (value) {
            return value;
        }
    }
    throw new Error(`Missing required environment variable (one of): ${names.join(', ')}`);
}

/** Parse an already-required env value as an integer. */
function parseIntEnv(names: string[], value: string): number {
    // Strip quotes if present (podman --env-file may include them)
    const cleaned = value.replace(/^["']|["']$/g, '');
    const parsed = parseInt(cleaned, 10);
    if (Number.isNaN(parsed)) {
        throw new Error(`Invalid integer for environment variable: ${names.join(' | ')}`);
    }
    return parsed;
}

export const config: Config = {
    // Server (env-only — see .cline/rules/env-policy.md)
    port: parseIntEnv(['PORT', 'AUTH_MIDDLEWARE_PORT'], requireEnvAny(['PORT', 'AUTH_MIDDLEWARE_PORT'])),
    nodeEnv: requireEnv('NODE_ENV'),

    // Auth0 (required — OAuth via Google or Microsoft)
    auth0: {
        domain: requireEnv('AUTH0_DOMAIN'),
        issuer: requireEnv('AUTH0_ISSUER'),
        audience: requireEnv('AUTH0_AUDIENCE'),
        jwksUri: requireEnv('AUTH0_JWKS_URI'),
        jwksTimeoutMs: parseIntEnv(['AUTH0_JWKS_TIMEOUT_MS'], requireEnv('AUTH0_JWKS_TIMEOUT_MS')),
        jwksRetries: parseIntEnv(['AUTH0_JWKS_RETRIES'], requireEnv('AUTH0_JWKS_RETRIES')),
        jwksRetryDelayMs: parseIntEnv(['AUTH0_JWKS_RETRY_DELAY_MS'], requireEnv('AUTH0_JWKS_RETRY_DELAY_MS')),
        clientId: process.env.AUTH0_CLIENT_ID,
        clientSecret: process.env.AUTH0_CLIENT_SECRET,
        managementDomain: process.env.AUTH0_MANAGEMENT_DOMAIN,
    },

    // Token cache TTL
    tokenCacheTtlSeconds: parseInt(requireEnv('TOKEN_CACHE_TTL_SECONDS'), 10),

    // DB transient-failure retry (tuning — env-only, see .cline/rules/env-policy.md)
    dbRetryAttempts: parseIntEnv(['DB_RETRY_ATTEMPTS'], requireEnv('DB_RETRY_ATTEMPTS')),
    dbRetryDelayMs: parseIntEnv(['DB_RETRY_DELAY_MS'], requireEnv('DB_RETRY_DELAY_MS')),
    dbConnectTimeoutMs: parseIntEnv(['DB_CONNECT_TIMEOUT_MS'], requireEnv('DB_CONNECT_TIMEOUT_MS')),
    dbHealthTimeoutMs: parseIntEnv(['DB_HEALTH_TIMEOUT_MS'], requireEnv('DB_HEALTH_TIMEOUT_MS')),

    // Database
    databaseUrl: requireEnv('DATABASE_URL'),

    // CORS
    corsOrigins: requireEnv('CORS_ORIGINS')
        .split(',')
        .map(s => s.trim()),


    // Frontend URL for OAuth callbacks
    frontendUrl: requireEnv('FRONTEND_URL'),

    // gRPC Server Port
    grpcPort: parseInt(requireEnv('GRPC_PORT'), 10),

    // Internal API Key
    internalApiKey: requireEnv('INTERNAL_API_KEY'),

    // JWT secret for email/password session tokens
    jwtSecret: requireEnv('JWT_SECRET'),

    // FalkorDB configuration (required — no hard-coded hosts/credentials)
    falkordbHost: requireEnv('FALKORDB_HOST'),
    falkordbPort: parseIntEnv(['FALKORDB_PORT'], requireEnv('FALKORDB_PORT')),
    falkordbUsername: requireEnv('FALKORDB_USERNAME'),
    falkordbPassword: requireEnv('FALKORDB_PASSWORD'),
    // Must match embeddings-service output and the processors'
    // create_vector_index dimension; override via FALKORDB_EMBEDDING_DIM only
    // when the whole pipeline is re-dimensioned together.
    embeddingDimension: parseIntEnv(['FALKORDB_EMBEDDING_DIM'], requireEnv('FALKORDB_EMBEDDING_DIM')),

    // Direct OAuth provider configs
    github: {
        clientId: process.env.GITHUB_CLIENT_ID,
        clientSecret: process.env.GITHUB_CLIENT_SECRET,
        redirectUri: process.env.GITHUB_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    slack: {
        clientId: process.env.SLACK_CLIENT_ID,
        clientSecret: process.env.SLACK_CLIENT_SECRET,
        redirectUri: process.env.SLACK_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    notion: {
        clientId: process.env.NOTION_CLIENT_ID,
        clientSecret: process.env.NOTION_CLIENT_SECRET,
        redirectUri: process.env.NOTION_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },

    gitlab: {
        clientId: process.env.GITLAB_CLIENT_ID,
        clientSecret: process.env.GITLAB_CLIENT_SECRET,
        redirectUri: process.env.GITLAB_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    bitbucket: {
        clientId: process.env.BITBUCKET_CLIENT_ID,
        clientSecret: process.env.BITBUCKET_CLIENT_SECRET,
        redirectUri: process.env.BITBUCKET_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    microsoft: {
        clientId: process.env.MICROSOFT_CLIENT_ID,
        clientSecret: process.env.MICROSOFT_CLIENT_SECRET,
        tenantId: process.env.MICROSOFT_TENANT_ID,
        redirectUri: process.env.MICROSOFT_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    google: {
        clientId: process.env.GOOGLE_CLIENT_ID,
        clientSecret: process.env.GOOGLE_CLIENT_SECRET,
        redirectUri: process.env.GOOGLE_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
    dropbox: {
        clientId: process.env.DROPBOX_CLIENT_ID,
        clientSecret: process.env.DROPBOX_CLIENT_SECRET,
        redirectUri: process.env.DROPBOX_REDIRECT_URI?.trim() || process.env.OAUTH_CALLBACK_URL?.trim(),
    },
};

export default config;


