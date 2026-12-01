import { Violation } from './types.js';

const PLACEHOLDER_TOKENS = [
  'example',
  'sample',
  'dummy',
  'placeholder',
  'your_key',
  'your-key',
  'your_api_key',
  'changeme',
  'replace_me',
  'insert_here',
  'todo',
  'redacted',
  'xxxxxxxx',
  '00000000',
  '12345678'
];

const KNOWN_EXAMPLE_KEYS = new Set([
  'AKIAIOSFODNN7EXAMPLE', // leakcheck-ignore
  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY' // leakcheck-ignore
]);

/**
 * Generates an actionable validity/urgency hint for a detected secret so developers
 * can prioritize remediation (e.g., live vs test key, temporary vs long-lived).
 */
export function getValidityHint(
  patternId: string,
  secret: string,
  lineContent: string
): string | undefined {
  if (KNOWN_EXAMPLE_KEYS.has(secret)) {
    return 'Known official documentation example key (not an active credential).';
  }

  const lowerSecret = secret.toLowerCase();
  const lowerLine = lineContent.toLowerCase();

  // Stripe live vs test vs restricted
  if (patternId.startsWith('stripe-')) {
    if (secret.startsWith('sk_live_')) {
      return 'This looks like a LIVE Stripe secret key — revoke and rotate immediately.';
    }
    if (secret.startsWith('rk_live_')) {
      return 'This looks like a LIVE Stripe restricted key — revoke in Stripe Dashboard.';
    }
    if (secret.startsWith('sk_test_') || secret.startsWith('rk_test_')) {
      return 'This looks like a Stripe TEST/sandbox key (lower urgency, but still avoid committing).';
    }
    if (secret.startsWith('whsec_')) {
      return 'Stripe webhook signing secret — rotate endpoint secret in Stripe Dashboard.';
    }
  }

  // AWS key types
  if (patternId === 'aws-access-key') {
    if (secret.startsWith('AKIA')) {
      return 'Long-term IAM user access key (live credential) — deactivate in AWS IAM immediately.';
    }
    if (secret.startsWith('ASIA')) {
      return 'Temporary AWS STS session key (expires, verify session TTL).';
    }
    if (secret.startsWith('ABIA') || secret.startsWith('ACCA')) {
      return 'AWS STS/context-specific access key ID.';
    }
  }

  // OpenAI key subtypes
  if (patternId === 'openai-api-key') {
    if (secret.startsWith('sk-admin-')) {
      return 'OpenAI organization ADMIN key (highest privilege) — revoke immediately.';
    }
    if (secret.startsWith('sk-svcacct-')) {
      return 'OpenAI service account key — rotate in OpenAI platform settings.';
    }
    if (secret.startsWith('sk-proj-')) {
      return 'Scoped OpenAI project key — revoke in OpenAI project API keys.';
    }
    if (secret.includes('T3BlbkFJ')) {
      return 'Legacy OpenAI user secret key — revoke and migrate to a scoped project key.';
    }
  }

  // Anthropic
  if (patternId === 'anthropic-api-key') {
    return 'Live Anthropic Claude API key — revoke in Anthropic Console.';
  }

  // GitHub tokens
  if (patternId.startsWith('github-')) {
    if (secret.startsWith('ghp_')) {
      return 'Classic GitHub Personal Access Token — revoke in GitHub Developer Settings.';
    }
    if (secret.startsWith('github_pat_')) {
      return 'Fine-grained GitHub PAT — revoke in GitHub Developer Settings.';
    }
    if (secret.startsWith('gho_')) {
      return 'GitHub OAuth user token — revoke app authorization.';
    }
    if (secret.startsWith('ghs_')) {
      return 'Short-lived GitHub App installation token (expires automatically, usually 1h).';
    }
    if (secret.startsWith('ghr_')) {
      return 'GitHub App refresh token — rotate immediately.';
    }
  }

  // Square live vs sandbox
  if (patternId.startsWith('square-')) {
    if (secret.startsWith('sandbox-')) {
      return 'Square SANDBOX credential (test environment only).';
    }
    return 'Square PRODUCTION credential — revoke in Square Developer Dashboard.';
  }

  // Database URIs: local vs remote
  if (
    patternId.endsWith('-credentials') ||
    patternId.endsWith('-uri-password') ||
    patternId === 'cassandra-connection-uri' ||
    patternId === 'elasticsearch-basic-auth' ||
    patternId === 'mssql-connection-string'
  ) {
    if (
      lowerLine.includes('localhost') ||
      lowerLine.includes('127.0.0.1') ||
      lowerLine.includes('0.0.0.0') ||
      lowerLine.includes('@db:') ||
      lowerLine.includes('@postgres:')
    ) {
      return 'Local/container development database URI with credentials (still prefer .env).';
    }
    return 'Remote database connection string with cleartext credentials — rotate password immediately.';
  }

  // JWT expiration inspection
  if (patternId === 'jwt-hardcoded-secret' || secret.startsWith('eyJ')) {
    const jwtHint = inspectJwtExpiry(secret);
    if (jwtHint) return jwtHint;
  }

  // Supabase service_role vs anon
  if (patternId === 'supabase-service-role-key') {
    return 'Supabase service_role key bypasses Row-Level Security (CRITICAL) — rotate immediately.';
  }
  if (patternId === 'supabase-anon-key') {
    return 'Supabase public anon key (client-safe when RLS is enabled, still best kept in env config).';
  }

  // Generic placeholder check
  if (PLACEHOLDER_TOKENS.some(tok => lowerSecret.includes(tok))) {
    return 'Looks like a placeholder or test value — verify before rotating.';
  }

  if (lowerLine.includes('test') || lowerLine.includes('mock') || lowerLine.includes('sandbox')) {
    return 'Appears in test/sandbox context — confirm whether this is a real credential.';
  }

  return undefined;
}

function inspectJwtExpiry(token: string): string | undefined {
  const parts = token.split('.');
  if (parts.length !== 3) return undefined;
  try {
    const payloadJson = Buffer.from(parts[1], 'base64url').toString('utf-8');
    const payload = JSON.parse(payloadJson) as { exp?: unknown; role?: unknown };
    const roleNote = typeof payload.role === 'string' ? ` (role: ${payload.role})` : '';
    if (typeof payload.exp === 'number') {
      const nowSec = Math.floor(Date.now() / 1000);
      if (payload.exp < nowSec) {
        return `Expired JWT token${roleNote} (expired ${new Date(payload.exp * 1000).toISOString().slice(0, 10)}).`;
      }
      return `Active/unexpired JWT token${roleNote} (expires ${new Date(payload.exp * 1000).toISOString().slice(0, 10)}).`;
    }
    return `JWT token without exp claim${roleNote} — may remain valid indefinitely.`;
  } catch {
    return undefined;
  }
}

export function adjustSeverityForHint(
  patternSeverity: Violation['severity'],
  patternId: string,
  secret: string
): Violation['severity'] {
  if (KNOWN_EXAMPLE_KEYS.has(secret)) {
    return 'LOW';
  }
  if (
    (patternId === 'stripe-secret-key' || patternId === 'stripe-restricted-key') &&
    (secret.startsWith('sk_test_') || secret.startsWith('rk_test_'))
  ) {
    return 'LOW';
  }
  return patternSeverity;
}
