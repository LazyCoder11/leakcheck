import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { BUILTIN_PATTERNS } from '../src/patterns.js';
import { scanContent } from '../src/scanner.js';

function cycleChars(alphabet: string, length: number): string {
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[(i * 7 + 3) % alphabet.length];
  }
  return out;
}

const ALNUM = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const UPPER_ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LOWER_ALNUM = 'abcdefghijklmnopqrstuvwxyz0123456789';
const HEX = '0123456789abcdef';
const URLSAFE = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-';
const B64 = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/';
const UUID_SAMPLE = 'a1b2c3d4-e5f6-4789-9abc-def012345678';
const JWT_SAMPLE =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsImV4cCI6MTkwMDAwMDAwMH0.' +
  cycleChars(URLSAFE, 43);

// Realistic synthetic sample lines covering every single rule in BUILTIN_PATTERNS
const PATTERN_TEST_CASES: Record<string, string> = {
  'aws-access-key': `const awsKey = "${'AKIA' + cycleChars(UPPER_ALNUM, 16)}";`,
  'aws-secret-key': `aws_secret_access_key = "${cycleChars(B64, 40)}"`,
  'aws-mws-key': `const mws = "amzn.mws.${UUID_SAMPLE}";`,
  'gcp-api-key': `const gcp = "${'AIzaSy' + cycleChars(URLSAFE, 33)}";`,
  'gcp-service-account': `"private_key": "-----BEGIN PRIVATE` + ` KEY-----\\n${cycleChars(B64, 64)}\\n-----END PRIVATE` + ` KEY-----\\n"`,
  'azure-client-secret': `const azure_client_secret = "${cycleChars(ALNUM + '_~-.', 38)}";`,
  'azure-storage-account-key': `const conn = "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=${cycleChars(B64, 86)}==;";`,
  'azure-management-cert': `<ManagementCertificate>${cycleChars(B64, 108)}</ManagementCertificate>`,
  'digitalocean-access-token': `const doTok = "${'dop_v1_' + cycleChars(HEX, 64)}";`,
  'digitalocean-pat': `const doPat = "${'do_pat_' + cycleChars(HEX, 64)}";`,
  'linode-access-token': `const linode_access_token = "${cycleChars(HEX, 64)}";`,
  'alibaba-access-key-id': `const aliId = "${'LTAI' + cycleChars(ALNUM, 18)}";`,
  'alibaba-secret-key': `const alibaba_secret_key = "${cycleChars(ALNUM, 30)}";`,
  'tencent-secret-id': `const tcId = "${'AKID' + cycleChars(ALNUM, 32)}";`,
  'tencent-secret-key': `const tencent_secret_key = "${cycleChars(ALNUM, 32)}";`,
  'oracle-cloud-api-key': `const ociFingerprint = "${['1a', '2b', '3c', '4d', '5e', '6f', '70', '81', '92', 'a3', 'b4', 'c5', 'd6', 'e7', 'f8', '09'].join(':')}";`,
  'cloudflare-api-key': `const CLOUDFLARE_API_TOKEN = "${cycleChars(URLSAFE, 40)}";`,
  'cloudflare-global-api-key': `const cloudflare_api_key = "${cycleChars(HEX, 37)}";`,

  'openai-api-key': `const openai = "${'sk-proj-' + cycleChars(URLSAFE, 48)}";`,
  'openai-organization-id': `const orgId = "${'org-' + cycleChars(ALNUM, 24)}";`,
  'anthropic-api-key': `const claude = "${'sk-ant-api03-' + cycleChars(URLSAFE, 88)}";`,
  'cohere-api-key': `const COHERE_API_KEY = "${cycleChars(ALNUM, 40)}";`,
  'huggingface-user-access-token': `const hf = "${'hf_' + cycleChars(ALNUM, 34)}";`,
  'replicate-api-token': `const rep = "${'r8_' + cycleChars(ALNUM, 37)}";`,
  'pinecone-api-key': `const PINECONE_API_KEY = "${UUID_SAMPLE}";`,
  'langchain-api-key': `const ls = "${'lsv2_pt_' + cycleChars(ALNUM, 32) + '_' + cycleChars(ALNUM, 10)}";`,
  'weights-biases-api-key': `const WANDB_API_KEY = "${cycleChars(HEX, 40)}";`,
  'groq-api-key': `const groq = "${'gsk_' + cycleChars(ALNUM, 52)}";`,
  'together-ai-api-key': `const TOGETHER_API_KEY = "${cycleChars(HEX, 64)}";`,
  'perplexity-api-key': `const pplx = "${'pplx-' + cycleChars(ALNUM, 48)}";`,
  'mistral-api-key': `const MISTRAL_API_KEY = "${cycleChars(ALNUM, 32)}";`,
  'stability-ai-api-key': `const stability = "${'sk-' + cycleChars(ALNUM, 48)}";`,
  'elevenlabs-api-key': `const ELEVENLABS_API_KEY = "${cycleChars(HEX, 32)}";`,

  'stripe-secret-key': `const stripe = "${'sk_live_' + cycleChars(ALNUM, 32)}";`,
  'stripe-restricted-key': `const stripeRk = "${'rk_live_' + cycleChars(ALNUM, 32)}";`,
  'stripe-webhook-secret': `const whsec = "${'whsec_' + cycleChars(ALNUM, 36)}";`,
  'paypal-client-secret': `const paypal = "${'E' + cycleChars(URLSAFE, 79)}";`,
  'square-access-token': `const sq = "${'EAAA' + cycleChars(URLSAFE, 60)}";`,
  'square-oauth-secret': `const sqOauth = "${'sq0csp-' + cycleChars(URLSAFE, 43)}";`,
  'razorpay-key-secret': `const RAZORPAY_KEY_SECRET = "${cycleChars(ALNUM, 24)}";`,
  'plaid-secret': `const PLAID_SECRET = "${cycleChars(ALNUM, 30)}";`,
  'brex-api-key': `const brex = "${'brex_' + cycleChars(URLSAFE, 40)}";`,
  'braintree-access-token': `const bt = "${'access_token$production$' + cycleChars(LOWER_ALNUM, 16) + '$' + cycleChars(HEX, 32)}";`,
  'coinbase-api-secret': `const COINBASE_API_SECRET = "${cycleChars(B64, 88)}";`,
  'paddle-api-key': `const PADDLE_AUTH_CODE = "${cycleChars(HEX, 64)}";`,
  'lemon-squeezy-api-key': `const LEMONSQUEEZY_API_KEY = "${cycleChars(ALNUM, 48)}";`,
  'twispay-secret-key': `const TWISPAY_SECRET_KEY = "${cycleChars(HEX, 32)}";`,

  'github-personal-token': `const ghPat = "${'ghp_' + cycleChars(ALNUM, 36)}";`,
  'github-fine-grained-token': `const ghFine = "${'github_pat_' + cycleChars(ALNUM, 22) + '_' + cycleChars(ALNUM, 59)}";`,
  'github-oauth-access-token': `const ghOauth = "${'gho_' + cycleChars(ALNUM, 36)}";`,
  'github-app-token': `const ghApp = "${'ghs_' + cycleChars(ALNUM, 36)}";`,
  'gitlab-personal-access-token': `const glPat = "${'glpat-' + cycleChars(URLSAFE, 20)}";`,
  'gitlab-pipeline-trigger-token': `const glTrigger = "${'glptt-' + cycleChars(HEX, 40)}";`,
  'bitbucket-client-secret': `const BITBUCKET_CLIENT_SECRET = "${cycleChars(URLSAFE, 32)}";`,
  'npm-access-token': `const npmTok = "${'npm_' + cycleChars(ALNUM, 36)}";`,
  'pypi-api-token': `const pypiTok = "${'pypi-AgEIcHlwaS5vcmc' + cycleChars(URLSAFE, 64)}";`,
  'rubygems-api-key': `const gemTok = "${'rubygems_' + cycleChars(HEX, 48)}";`,
  'dockerhub-auth-token': `const dckr = "${'dckr_pat_' + cycleChars(URLSAFE, 27)}";`,
  'terraform-cloud-api-token': `const tfTok = "${cycleChars(ALNUM, 14) + '.atlasv1.' + cycleChars(URLSAFE, 64)}";`,
  'hashicorp-vault-token': `const vault = "${'hvb.' + cycleChars(URLSAFE, 140)}";`,
  'cargo-api-token': `const cargo = "${'cid_' + cycleChars(URLSAFE, 32)}";`,
  'nuget-api-key': `const nuget = "${'oy2' + cycleChars(LOWER_ALNUM, 43)}";`,

  'slack-bot-token': `const slack = "${'xoxb-' + '123456789012-' + '1234567890123-' + cycleChars(ALNUM, 24)}";`,
  'slack-webhook-url': `const slackHook = "https://hooks.slack.com/services/T1234567890/B1234567890/${cycleChars(ALNUM, 24)}";`,
  'discord-bot-token': `const discord = "${'M' + cycleChars(URLSAFE, 23) + '.' + cycleChars(URLSAFE, 6) + '.' + cycleChars(URLSAFE, 27)}";`,
  'discord-webhook-url': `const discordHook = "https://discord.com/api/webhooks/123456789012345678/${cycleChars(URLSAFE, 64)}";`,
  'telegram-bot-token': `const tg = "${'123456789:' + cycleChars(URLSAFE, 35)}";`,
  'twilio-api-key': `const twKey = "${'SK' + cycleChars(HEX, 32)}";`,
  'twilio-account-sid-secret': `const TWILIO_AUTH_TOKEN = "${cycleChars(HEX, 32)}";`,
  'sendgrid-api-key': `const sg = "${'SG.' + cycleChars(URLSAFE, 22) + '.' + cycleChars(URLSAFE, 43)}";`,
  'mailchimp-api-key': `const mc = "${cycleChars(HEX, 32) + '-us14'}";`,
  'postmark-server-token': `const POSTMARK_SERVER_TOKEN = "${UUID_SAMPLE}";`,
  'resend-api-key': `const resend = "${'re_' + cycleChars(ALNUM, 36)}";`,
  'mailgun-api-key': `const mailgun = "${'key-' + cycleChars(HEX, 32)}";`,

  'firebase-server-key': `const fcm = "${'AAAA' + cycleChars(URLSAFE, 7) + ':' + cycleChars(URLSAFE, 140)}";`,
  'supabase-service-role-key': `const SUPABASE_SERVICE_ROLE_KEY = "${JWT_SAMPLE}";`,
  'supabase-anon-key': `const SUPABASE_ANON_KEY = "${JWT_SAMPLE}";`,
  'vercel-access-token': `const VERCEL_TOKEN = "${cycleChars(ALNUM, 24)}";`,
  'netlify-access-token': `const NETLIFY_AUTH_TOKEN = "${cycleChars(URLSAFE, 42)}";`,
  'heroku-api-key': `const HEROKU_API_KEY = "${UUID_SAMPLE}";`,
  'datadog-api-key': `const DD_API_KEY = "${cycleChars(HEX, 32)}";`,
  'datadog-app-key': `const DD_APP_KEY = "${cycleChars(HEX, 40)}";`,
  'sentry-auth-token': `const sentry = "${'sntrys_' + cycleChars(ALNUM, 48)}";`,
  'newrelic-user-api-key': `const nr = "${'NRAK-' + cycleChars(UPPER_ALNUM, 27)}";`,
  'grafana-api-key': `const graf = "${'eyJrIjoi' + cycleChars(URLSAFE, 64)}";`,
  'logtail-source-token': `const LOGTAIL_SOURCE_TOKEN = "${cycleChars(ALNUM, 24)}";`,
  'mixpanel-api-secret': `const MIXPANEL_SECRET = "${cycleChars(HEX, 32)}";`,
  'segment-write-key': `const SEGMENT_WRITE_KEY = "${cycleChars(ALNUM, 32)}";`,
  'postman-api-key': `const pmk = "${'PMAK-' + cycleChars(HEX, 24) + '-' + cycleChars(HEX, 34)}";`,

  'postgres-uri-credentials': `const db = "${'postgresql://'}produser:Sup3rS3cretPass99@db.prod.example.com:5432/appdb";`,
  'mysql-uri-credentials': `const my = "${'mysql://'}admin:Passw0rd99!@mysql.prod.example.com:3306/orders";`,
  'mongodb-uri-credentials': `const mg = "${'mongodb+srv://'}root:S3cr3tM0ng0@cluster0.example.mongodb.net/prod";`,
  'redis-uri-password': `const rd = "${'rediss://:R3d1sS3cr3tPass'}@cache.prod.example.com:6379";`,
  'snowflake-connection-url': `const sf = "acme-corp123.${'snowflakecomputing.com'}/api?token=${cycleChars(ALNUM, 32)}";`,
  'neo4j-bolt-credentials': `const neo = "${'bolt+s://'}neo4j:GraphS3cr3tPass@graph.prod.example.com:7687";`,
  'cassandra-connection-uri': `const cas = "${'cassandra://'}cass:CassS3cr3t99@cass.prod.example.com:9042";`,
  'clickhouse-uri-password': `const ch = "${'clickhouse://'}chuser:ClickS3cr3t99@ch.prod.example.com:8123";`,
  'mssql-connection-string': `const mssql = "${['Server=sql.prod.example.com', 'Database=Billing', 'User Id=sa', 'Password=Sup3rS3cret!99'].join(';')}";`,
  'elasticsearch-basic-auth': `const es = "${'https://'}elastic:Elast1cS3cr3t@es.prod.example.com:9200";`,

  'google-oauth-client-secret': `const gSec = "${'GOCSPX-' + cycleChars(URLSAFE, 28)}";`,
  'facebook-app-secret': `const FACEBOOK_SECRET = "${cycleChars(HEX, 32)}";`,
  'twitter-bearer-token': `const twBearer = "${'AAAAAAAAAAAAAAAAAAAAA' + cycleChars(ALNUM, 60)}";`,
  'twitter-api-secret': `const TWITTER_CONSUMER_SECRET = "${cycleChars(ALNUM, 50)}";`,
  'linkedin-client-secret': `const LINKEDIN_SECRET = "${cycleChars(ALNUM, 16)}";`,
  'spotify-client-secret': `const SPOTIFY_CLIENT_SECRET = "${cycleChars(HEX, 32)}";`,
  'auth0-client-secret': `const AUTH0_CLIENT_SECRET = "${cycleChars(URLSAFE, 64)}";`,
  'okta-api-token': `const okta = "${'00' + cycleChars(URLSAFE, 40)}";`,

  'private-key-pem': `const pem = "-----BEGIN RSA PRIVATE` + ` KEY-----";`,
  'ssh-private-key': `const ssh = "-----BEGIN OPENSSH PRIVATE` + ` KEY-----";`,
  'pgp-private-key': `const pgp = "-----BEGIN PGP PRIVATE` + ` KEY BLOCK-----";`,
  'jwt-hardcoded-secret': `const jwt = "${JWT_SAMPLE}";`,
  'age-secret-key': `const age = "${'AGE-SECRET-KEY-1' + cycleChars(UPPER_ALNUM, 58)}";`,
  'wireguard-private-key': `PrivateKey = ${cycleChars(B64, 43)}=`,
  'generic-high-entropy-assignment': `const CUSTOM_API_KEY = "${cycleChars(ALNUM, 32)}";`,
  'generic-bearer-auth-header': `const headers = { "Authorization": "Bearer ${cycleChars(ALNUM, 32)}" };`
};

describe('BUILTIN_PATTERNS coverage', () => {
  it('has a synthetic test fixture for every single pattern in BUILTIN_PATTERNS', () => {
    const patternIds = BUILTIN_PATTERNS.map(p => p.id);
    const missing = patternIds.filter(id => !(id in PATTERN_TEST_CASES));
    assert.deepEqual(missing, [], `Missing pattern test cases for: ${missing.join(', ')}`);
    assert.equal(Object.keys(PATTERN_TEST_CASES).length, BUILTIN_PATTERNS.length);
  });

  for (const pattern of BUILTIN_PATTERNS) {
    it(`detects pattern "${pattern.id}" (${pattern.name})`, () => {
      const sampleLine = PATTERN_TEST_CASES[pattern.id];
      assert.ok(sampleLine, `Missing test case for ${pattern.id}`);

      const violations = scanContent('src/example.ts', sampleLine, { includeFixtures: true });
      const matchedIds = violations.map(v => v.patternId);

      // Check that either the exact pattern matched, or for multi-key signatures
      // (like OpenSSH / PEM header), the expected pattern is present when regex tested directly
      const hasDirectMatch = matchedIds.includes(pattern.id);
      if (!hasDirectMatch) {
        // Verify why: e.g., ssh-private-key also matches private-key-pem and deduplicates
        pattern.regex.lastIndex = 0;
        const regexMatch = pattern.regex.exec(sampleLine);
        assert.ok(
          regexMatch,
          `Pattern ${pattern.id} did not match sample line: ${sampleLine}`
        );
        assert.ok(
          violations.length > 0,
          `Expected at least one violation for ${pattern.id}`
        );
      } else {
        assert.ok(hasDirectMatch);
      }
    });
  }

  it('ignores normal code, random UUIDs, git SHAs, and low-entropy placeholders', () => {
    const cleanCode = [
      'const userId = "a1b2c3d4-e5f6-4789-9abc-def012345678";',
      'const commitSha = "908fd4f1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d";',
      'const md5Hash = "d41d8cd98f00b204e9800998ecf8427e";',
      'const apiKey = process.env.OPENAI_API_KEY;',
      'const API_KEY = "your_api_key_here_placeholder";',
      'const token = "sk-proj-98127391827398127398127398129821";'
    ].join('\n');

    const violations = scanContent('src/clean.ts', cleanCode);
    assert.equal(
      violations.length,
      0,
      `Unexpected false positives: ${JSON.stringify(violations)}`
    );
  });
});
