#!/usr/bin/env node
// Secret Sweeper — scan + sweep plan for solo / AI-built apps.
// Finds leaked secrets in files you are about to share or publish, then tells
// you what to rotate first (with provider console links), produces a cleaned
// copy of each affected file, and generates a prevention pack (.gitignore,
// .env.example, pre-commit, GitHub Actions) so it does not happen again.
//
// 100% local: no network calls, no live key verification, no storage.
// Full secret values are never printed — masked previews only.
//
// CLI:  node secret-sweeper.mjs <file-or-dir...> [--json] [--clean <dir>] [--pack <dir>]
// Exit: 1 when a critical/high finding exists, 0 otherwise, 2 on usage error.

// === SECRET SWEEPER CORE START ===
// Pure, dependency-free core shared by the CLI and the offline browser demo.
// No Node APIs in here — the demo embeds this exact block.

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, review: 3, info: 4 };

const PROVIDERS = {
  github: {
    label: "GitHub token",
    envName: "GITHUB_TOKEN",
    rotateUrl: "https://github.com/settings/tokens",
    rotateSteps: "GitHub → Settings → Developer settings → Personal access tokens → delete this token, then create a new one with the smallest scope you need.",
  },
  aws: {
    label: "AWS access key",
    envName: "AWS_ACCESS_KEY_ID",
    rotateUrl: "https://console.aws.amazon.com/iam/",
    rotateSteps: "AWS Console → IAM → Users → Security credentials → deactivate this access key, create a new one, update your app, then delete the old key.",
  },
  stripe: {
    label: "Stripe key",
    envName: "STRIPE_SECRET_KEY",
    rotateUrl: "https://dashboard.stripe.com/apikeys",
    rotateSteps: "Stripe Dashboard → Developers → API keys → Roll key. Rolling expires the old key after a grace window you choose.",
  },
  cloudflare: {
    label: "Cloudflare API token",
    envName: "CLOUDFLARE_API_TOKEN",
    rotateUrl: "https://dash.cloudflare.com/profile/api-tokens",
    rotateSteps: "Cloudflare Dashboard → My Profile → API Tokens → Roll this token (or delete it and create a new one scoped to only the zones/permissions you need).",
  },
  supabase: {
    label: "Supabase key",
    envName: "SUPABASE_SERVICE_ROLE_KEY",
    rotateUrl: "https://supabase.com/dashboard",
    rotateSteps: "Supabase Dashboard → your project → Project Settings → API → reset the service_role secret. Note: resetting also changes the anon key — update both everywhere.",
  },
  google: {
    label: "Google API key",
    envName: "GOOGLE_API_KEY",
    rotateUrl: "https://console.cloud.google.com/apis/credentials",
    rotateSteps: "Google Cloud Console → APIs & Services → Credentials → regenerate this key, and add API + application restrictions so a leaked copy is useless.",
  },
  firebase: {
    label: "Firebase web config",
    envName: "FIREBASE_API_KEY",
    rotateUrl: "https://console.cloud.google.com/apis/credentials",
    rotateSteps: "No rotation needed for the web apiKey itself — it only identifies your Firebase project. Protect data with Firestore/Storage security rules and App Check instead.",
  },
  openai: {
    label: "OpenAI API key",
    envName: "OPENAI_API_KEY",
    rotateUrl: "https://platform.openai.com/api-keys",
    rotateSteps: "OpenAI Platform → API keys → revoke this key, then create a new one. Check Usage for calls you do not recognise.",
  },
  anthropic: {
    label: "Anthropic API key",
    envName: "ANTHROPIC_API_KEY",
    rotateUrl: "https://console.anthropic.com/settings/keys",
    rotateSteps: "Anthropic Console → Settings → API keys → delete this key and create a new one. Check usage for calls you do not recognise.",
  },
  slack: {
    label: "Slack token / webhook",
    envName: "SLACK_TOKEN",
    rotateUrl: "https://api.slack.com/apps",
    rotateSteps: "Slack API → Your Apps → your app → OAuth & Permissions (or Incoming Webhooks) → revoke/regenerate the token or webhook URL.",
  },
  discord: {
    label: "Discord webhook",
    envName: "DISCORD_WEBHOOK_URL",
    rotateUrl: "https://discord.com/developers/applications",
    rotateSteps: "Discord → Server Settings → Integrations → Webhooks → delete this webhook and create a new one. Anyone with the URL can post to your channel.",
  },
  "private-key": {
    label: "Private key",
    envName: "PRIVATE_KEY",
    rotateUrl: null,
    rotateSteps: "Treat this key as compromised: generate a new key pair, deploy the new public key everywhere the old one was trusted, then remove the old public key. Never reuse this private key.",
  },
  "connection-string": {
    label: "Database / service connection string",
    envName: "DATABASE_URL",
    rotateUrl: null,
    rotateSteps: "Change the password in the database/service first, then update the connection string everywhere it is used. Until the password changes, anyone with this string has full access.",
  },
  jwt: {
    label: "JSON Web Token (JWT)",
    envName: "JWT_TOKEN",
    rotateUrl: null,
    rotateSteps: "If this is a live session/service token, revoke it at the issuer and rotate the signing secret if it may have leaked with it.",
  },
  generic: {
    label: "Possible secret (context match)",
    envName: "SECRET_VALUE",
    rotateUrl: null,
    rotateSteps: "Find where this value was issued, rotate/revoke it there first, then move the new value into an environment variable or secret manager.",
  },
};

function maskSecret(value) {
  if (!value) return "";
  if (value.length <= 8) return value.slice(0, 2) + "…";
  return value.slice(0, 4) + "…" + value.slice(-2);
}

function shannonEntropy(str) {
  if (!str) return 0;
  const freq = new Map();
  for (const ch of str) freq.set(ch, (freq.get(ch) || 0) + 1);
  let h = 0;
  for (const n of freq.values()) {
    const p = n / str.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function charClasses(str) {
  let n = 0;
  if (/[a-z]/.test(str)) n++;
  if (/[A-Z]/.test(str)) n++;
  if (/[0-9]/.test(str)) n++;
  if (/[^A-Za-z0-9]/.test(str)) n++;
  return n;
}

const PLACEHOLDER_PATTERNS = [
  /your[_-]?(api[_-]?key|secret|token|password|key|value)/i,
  /^(x{3,}|\*{3,}|\.{3,}|-{3,})$/i,
  /change[_-]?me/i,
  /placeholder/i,
  /^(example|sample|demo|test|fake|dummy|todo|none|null|undefined|redacted|insert|replace)/i,
  /^<[^>]+>$/,
  /^\$\{[^}]+\}$/,
  /^(process\.env|os\.environ|import\.meta\.env|Deno\.env)/,
  /^(true|false|yes|no|on|off)$/i,
  /example\.(com|org|net)/i,
];

function isPlaceholder(value) {
  const v = String(value).trim();
  if (!v) return true;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(v));
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX_HASH_RE = /^[0-9a-f]{32,128}$/i;

function trapReason(name, value) {
  if (UUID_RE.test(value)) return "UUID — an identifier, not a secret";
  if (/^sha(1|256|384|512)-/i.test(value)) return "integrity hash (lockfile/checksum), not a secret";
  if (HEX_HASH_RE.test(value) && /(sha|hash|checksum|integrity|digest|commit|etag)/i.test(name || ""))
    return "hex hash in a hash/checksum field, not a secret";
  if (isPlaceholder(value)) return "placeholder value, not a real secret";
  return null;
}

function isFixturePath(file) {
  const f = String(file).replace(/\\/g, "/");
  return /(^|\/)(test|tests|__tests__|fixtures?|examples?|spec|samples?)(\/|$)/i.test(f) ||
    /\.(test|spec)\.[a-z]+$/i.test(f) ||
    /_test\.[a-z]+$/i.test(f);
}

function isLockfile(file) {
  return /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Cargo\.lock|Gemfile\.lock|poetry\.lock)$/i.test(String(file));
}

function fileKind(file) {
  const f = String(file).toLowerCase();
  if (/(^|\/)\.env(\.|$)/.test(f) || f.endsWith(".env")) return "env";
  if (f.endsWith("wrangler.toml")) return "wrangler";
  if (/\.(m?js|cjs|jsx|ts|tsx|mts|cts)$/.test(f)) return "js";
  if (/\.(json|jsonc)$/.test(f)) return "json";
  if (/\.(ya?ml)$/.test(f)) return "yaml";
  if (/\.toml$/.test(f)) return "toml";
  if (/\.(py)$/.test(f)) return "python";
  if (/\.(html?|txt|md|log|sh|bash|zsh|ini|cfg|conf|xml|php|rb|go|java|kt|swift|rs|cs)$/.test(f)) return "text";
  return "text";
}

function toEnvName(raw, fallback) {
  const cleaned = String(raw || "")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^A-Za-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
  if (cleaned.length >= 3) return cleaned;
  return fallback || "SECRET_VALUE";
}

function decodeJwtPayload(token) {
  try {
    const part = token.split(".")[1];
    if (!part) return null;
    let b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4) b64 += "=";
    let json;
    if (typeof atob === "function") {
      json = decodeURIComponent(escape(atob(b64)));
    } else if (typeof Buffer !== "undefined") {
      json = Buffer.from(b64, "base64").toString("utf8");
    } else return null;
    return JSON.parse(json);
  } catch {
    return null;
  }
}

// Provider signature detectors. Each returns partial findings for one match.
const SIGNATURES = [
  {
    id: "private-key",
    re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g,
    classify: () => ({ provider: "private-key", severity: "critical", envName: "PRIVATE_KEY", kind: "Private key block" }),
  },
  {
    id: "github-fine-grained",
    re: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g,
    classify: () => ({ provider: "github", severity: "high", envName: "GITHUB_TOKEN", kind: "GitHub fine-grained personal access token (scoped, but still a live credential)" }),
  },
  {
    id: "github-classic",
    re: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b/g,
    classify: (m) => ({
      provider: "github",
      severity: "critical",
      envName: "GITHUB_TOKEN",
      kind: m[1] === "ghp" ? "GitHub classic personal access token (broad scope)" : "GitHub OAuth/app token",
    }),
  },
  {
    id: "aws-access-key",
    re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g,
    classify: (m) => ({
      provider: "aws",
      severity: m[1] === "ASIA" ? "high" : "critical",
      envName: "AWS_ACCESS_KEY_ID",
      kind: m[1] === "ASIA" ? "AWS temporary access key ID (ASIA — short-lived, rotate anyway)" : "AWS long-lived access key ID",
    }),
  },
  {
    id: "stripe-live",
    re: /\b(sk|rk)_live_[A-Za-z0-9]{16,99}\b/g,
    classify: () => ({ provider: "stripe", severity: "critical", envName: "STRIPE_SECRET_KEY", kind: "Stripe LIVE secret key — real money moves with this" }),
  },
  {
    id: "stripe-test",
    re: /\b(sk|rk)_test_[A-Za-z0-9]{16,99}\b/g,
    classify: () => ({ provider: "stripe", severity: "medium", envName: "STRIPE_SECRET_KEY", kind: "Stripe TEST secret key (no real money, still rotate — it proves the live key may be nearby)" }),
  },
  {
    id: "stripe-publishable",
    re: /\bpk_(live|test)_[A-Za-z0-9]{16,99}\b/g,
    classify: () => ({ provider: "stripe", severity: "info", envName: "STRIPE_PUBLISHABLE_KEY", kind: "Stripe publishable key — public by design, safe in client code" }),
  },
  {
    id: "anthropic",
    re: /\bsk-ant-[A-Za-z0-9_-]{20,200}\b/g,
    classify: () => ({ provider: "anthropic", severity: "high", envName: "ANTHROPIC_API_KEY", kind: "Anthropic API key" }),
  },
  {
    id: "openai",
    re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,200}\b/g,
    classify: () => ({ provider: "openai", severity: "high", envName: "OPENAI_API_KEY", kind: "OpenAI API key" }),
  },
  {
    id: "slack-token",
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,100}\b/g,
    classify: () => ({ provider: "slack", severity: "high", envName: "SLACK_TOKEN", kind: "Slack token" }),
  },
  {
    id: "slack-webhook",
    re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]{20,120}/g,
    classify: () => ({ provider: "slack", severity: "medium", envName: "SLACK_WEBHOOK_URL", kind: "Slack incoming webhook URL" }),
  },
  {
    id: "discord-webhook",
    re: /https:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/\d+\/[A-Za-z0-9_-]{20,120}/g,
    classify: () => ({ provider: "discord", severity: "medium", envName: "DISCORD_WEBHOOK_URL", kind: "Discord webhook URL" }),
  },
  {
    id: "google-api-key",
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    classify: (m, ctx) => {
      if (ctx.firebaseContext) {
        return { provider: "firebase", severity: "info", envName: "FIREBASE_API_KEY", kind: "Firebase web apiKey — public by design, it only identifies the project. Protect data with security rules, not by hiding this." };
      }
      return { provider: "google", severity: "medium", envName: "GOOGLE_API_KEY", kind: "Google API key — restrict it by API + app, or rotate if it is an unrestricted server key" };
    },
  },
  {
    id: "jwt",
    re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    classify: (m, ctx) => {
      const payload = decodeJwtPayload(m[0]);
      const role = payload && typeof payload.role === "string" ? payload.role : null;
      const iss = payload && typeof payload.iss === "string" ? payload.iss : "";
      if (role === "service_role") {
        return { provider: "supabase", severity: "critical", envName: "SUPABASE_SERVICE_ROLE_KEY", kind: "Supabase service_role key — bypasses Row Level Security, full database access. Never ship this to a browser or app." };
      }
      if (role === "anon") {
        return { provider: "supabase", severity: "info", envName: "SUPABASE_ANON_KEY", kind: "Supabase anon key — public by design IF Row Level Security is enabled on every table. Check RLS before trusting this." };
      }
      if (/supabase/i.test(iss)) {
        return { provider: "supabase", severity: "review", envName: "SUPABASE_KEY", kind: "Supabase JWT with an unrecognised role — check whether it is service_role in the dashboard" };
      }
      return { provider: "jwt", severity: "review", envName: "JWT_TOKEN", kind: "JWT found — could be a live session/service token, or a harmless example. Review before sharing." };
    },
  },
  {
    id: "connection-string",
    re: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp):\/\/[^\s:'"@\/]+:([^\s'"@\/]{4,})@[^\s'"\/]+/g,
    classify: (m) => ({
      provider: "connection-string",
      severity: "critical",
      envName: "DATABASE_URL",
      kind: `Connection string with an embedded password (${m[1]})`,
      secretGroup: 2,
    }),
  },
];

const SECRET_NAME_RE = /(api[_-]?key|secret|token|password|passwd|pwd|auth|credential|private[_-]?key|access[_-]?key|client[_-]?secret|service[_-]?role|signing|encryption[_-]?key|webhook)/i;
const CLOUDFLARE_NAME_RE = /(cloudflare|cf[_-]?(api)?[_-]?token|wrangler)/i;

function lineAndCol(text, index) {
  let line = 1;
  let lineStart = 0;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text[i] === "\n") { line++; lineStart = i + 1; }
  }
  return { line, column: index - lineStart + 1 };
}

function replacementFor(kind, envName, text, start, end) {
  // Returns {start, end, text} describing the cleaned-copy substitution.
  const before = text[start - 1];
  const after = text[end];
  const quoted = (before === '"' || before === "'" || before === "`") && after === before;
  if (kind === "env") return { start, end, text: "" };
  if (kind === "js" && quoted) return { start: start - 1, end: end + 1, text: `process.env.${envName}` };
  if (kind === "python" && quoted) return { start: start - 1, end: end + 1, text: `os.environ["${envName}"]` };
  if (quoted) return { start, end, text: `\${${envName}}` };
  return { start, end, text: `\${${envName}}` };
}

function scanText(file, text) {
  const findings = [];
  const ignored = [];
  const kind = fileKind(file);
  const fixture = isFixturePath(file);
  const lockfile = isLockfile(file);
  const firebaseContext = /firebase|initializeApp|firebaseConfig/i.test(text);
  const claimed = []; // [start,end] spans already reported, to avoid duplicates

  const overlaps = (s, e) => claimed.some(([cs, ce]) => s < ce && e > cs);

  function addFinding({ start, end, secretStart, secretEnd, provider, severity, envName, kindLabel, fix }) {
    const secret = text.slice(secretStart, secretEnd);
    const { line, column } = lineAndCol(text, start);
    const p = PROVIDERS[provider] || PROVIDERS.generic;
    const finalEnv = toEnvName(envName, p.envName);
    const repl = replacementFor(kind, finalEnv, text, secretStart, secretEnd);
    const finding = {
      file,
      line,
      column,
      provider,
      providerLabel: p.label,
      kind: kindLabel,
      severity,
      envName: finalEnv,
      masked: maskSecret(secret),
      rotateUrl: p.rotateUrl,
      rotateSteps: p.rotateSteps,
      fix: fix || `Move it to an environment variable (${finalEnv}) and rotate the leaked value first — cleaning the file does not un-leak it.`,
      _secretStart: secretStart,
      _secretEnd: secretEnd,
      _repl: repl,
    };
    if (fixture) {
      ignored.push({ file, line, masked: finding.masked, reason: `test/fixture/example path — assumed fake (${kindLabel}). Verify these are not real values.` });
      return;
    }
    findings.push(finding);
    claimed.push([start, end]);
  }

  function addIgnored(index, value, reason) {
    const { line } = lineAndCol(text, index);
    ignored.push({ file, line, masked: maskSecret(value), reason });
  }

  // 1) Provider signatures
  for (const sig of SIGNATURES) {
    sig.re.lastIndex = 0;
    let m;
    while ((m = sig.re.exec(text)) !== null) {
      const start = m.index;
      const end = start + m[0].length;
      if (overlaps(start, end)) continue;
      const c = sig.classify(m, { firebaseContext });
      let secretStart = start;
      let secretEnd = end;
      if (c.secretGroup && m[c.secretGroup]) {
        const gi = m[0].indexOf(m[c.secretGroup]);
        secretStart = start + gi;
        secretEnd = secretStart + m[c.secretGroup].length;
      }
      // Env name from an assignment on the same line, when present.
      const lineStart = text.lastIndexOf("\n", start) + 1;
      const beforeOnLine = text.slice(lineStart, start);
      const assign = beforeOnLine.match(/([A-Za-z0-9_.-]+)\s*[:=]\s*["'`]?\s*$/);
      const envName = assign ? toEnvName(assign[1], c.envName) : c.envName;
      addFinding({
        start, end, secretStart, secretEnd,
        provider: c.provider, severity: c.severity, envName, kindLabel: c.kind,
      });
    }
  }

  // 2) Cloudflare tokens (context-gated: 40-char token near a Cloudflare name)
  {
    const re = /\b([A-Za-z0-9_-]{40})\b/g;
    let m;
    while ((m = re.exec(text)) !== null) {
      const start = m.index;
      const end = start + m[0].length;
      if (overlaps(start, end)) continue;
      const window = text.slice(Math.max(0, start - 120), start);
      if (!CLOUDFLARE_NAME_RE.test(window) && kind !== "wrangler") continue;
      if (trapReason("cloudflare", m[1])) continue;
      if (charClasses(m[1]) < 2) continue;
      addFinding({
        start, end, secretStart: start, secretEnd: end,
        provider: "cloudflare", severity: "critical", envName: "CLOUDFLARE_API_TOKEN",
        kindLabel: "Cloudflare API token (40-character token next to a Cloudflare reference)",
      });
    }
  }

  // 3) wrangler.toml [vars] — plain vars are visible in the dashboard & repo
  if (kind === "wrangler") {
    const varsMatch = text.match(/\[vars\]([\s\S]*?)(?=\n\[|$)/);
    if (varsMatch) {
      const base = text.indexOf(varsMatch[0]);
      const entryRe = /^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"/gm;
      let m;
      while ((m = entryRe.exec(varsMatch[1])) !== null) {
        const name = m[1];
        const value = m[2];
        const vStart = base + varsMatch[0].indexOf(m[0]) + m[0].indexOf(value);
        const vEnd = vStart + value.length;
        if (overlaps(vStart, vEnd)) continue;
        const trap = trapReason(name, value);
        if (trap) { addIgnored(vStart, value, trap); continue; }
        const secretLike = SECRET_NAME_RE.test(name) || (value.length >= 16 && shannonEntropy(value) >= 3.5 && charClasses(value) >= 2);
        if (!secretLike) continue;
        addFinding({
          start: vStart, end: vEnd, secretStart: vStart, secretEnd: vEnd,
          provider: "cloudflare", severity: "high", envName: toEnvName(name, "WRANGLER_SECRET"),
          kindLabel: `Secret-looking value in wrangler.toml [vars] (${name}) — [vars] are plain text, visible to anyone with repo or dashboard access`,
          fix: `Remove ${name} from [vars] and set it as an encrypted secret instead: wrangler secret put ${toEnvName(name, "SECRET")}. Then rotate the value — it has been sitting in plain text.`,
        });
      }
    }
  }

  // 4) Assignments: KEY = "value" / KEY: "value" / .env KEY=value
  if (!lockfile) {
    const assignRe = /["']?([A-Za-z0-9_.-]+)["']?\s*[:=]\s*(?:"([^"\n]{4,})"|'([^'\n]{4,})'|([^\s#\n]{4,}))/g;
    let m;
    while ((m = assignRe.exec(text)) !== null) {
      const name = m[1];
      const value = m[2] ?? m[3] ?? m[4] ?? "";
      if (!value) continue;
      const quoted = m[2] !== undefined || m[3] !== undefined;
      if (!quoted) {
        // Unquoted values are only literal secrets in env/config syntax.
        // In JS/Python/JSON an unquoted right-hand side is a code expression
        // (variable, call, regex), never a hard-coded secret.
        if (kind === "js" || kind === "python" || kind === "json") continue;
        if (/[();{}\[\]]/.test(value) || value.startsWith("/")) continue;
        if (!/^[A-Za-z0-9_\-./+=:@%~]+$/.test(value)) continue;
        // Shell/text: only shouty ENV_STYLE names count as assignments.
        if (kind === "text" && !/^[A-Z][A-Z0-9_]*$/.test(name)) continue;
      }
      const vStart = m.index + m[0].indexOf(value);
      const vEnd = vStart + value.length;
      if (overlaps(vStart, vEnd)) continue;
      const secretName = SECRET_NAME_RE.test(name);
      const inEnvFile = kind === "env";
      if (!secretName && !inEnvFile) continue;
      if (/^(https?|wss?):\/\//i.test(value) && !/:[^/@]+@/.test(value)) {
        if (secretName) addIgnored(vStart, value, "plain URL without embedded credentials");
        continue;
      }
      const trap = trapReason(name, value);
      if (trap) { addIgnored(vStart, value, trap); continue; }
      if (/^(process\.env|os\.environ|import\.meta\.env|Deno\.env|\$\{|%[A-Z_]+%)/.test(value)) {
        addIgnored(vStart, value, "environment-variable reference, not a literal secret");
        continue;
      }
      const entropy = shannonEntropy(value);
      const classes = charClasses(value);
      const looksSecret = value.length >= 12 && entropy >= 3.2 && classes >= 2;
      const awsSecretShape = /aws/i.test(name) && /^[A-Za-z0-9/+=]{40}$/.test(value);
      if (awsSecretShape) {
        addFinding({
          start: vStart, end: vEnd, secretStart: vStart, secretEnd: vEnd,
          provider: "aws", severity: "critical", envName: "AWS_SECRET_ACCESS_KEY",
          kindLabel: "AWS secret access key (40-character value in an AWS secret field)",
        });
        continue;
      }
      if (inEnvFile && secretName && value.length >= 8) {
        addFinding({
          start: vStart, end: vEnd, secretStart: vStart, secretEnd: vEnd,
          provider: "generic",
          severity: /(password|secret|private|service_role)/i.test(name) ? "critical" : "high",
          envName: toEnvName(name, "SECRET_VALUE"),
          kindLabel: `Secret in a .env file (${name}) — fine locally, critical if this file is committed or shared`,
          fix: `Keep ${toEnvName(name, "SECRET_VALUE")} only in your local .env, add .env to .gitignore, and rotate the value if this file was ever committed or sent anywhere.`,
        });
        continue;
      }
      if (secretName && looksSecret) {
        addFinding({
          start: vStart, end: vEnd, secretStart: vStart, secretEnd: vEnd,
          provider: "generic",
          severity: /(password|secret|private)/i.test(name) ? "high" : "medium",
          envName: toEnvName(name, "SECRET_VALUE"),
          kindLabel: `Hard-coded value in a secret-named field (${name})`,
        });
        continue;
      }
      if (secretName && value.length >= 8 && !looksSecret) {
        addIgnored(vStart, value, "secret-named field but low-entropy/short value — likely a label or setting, not a credential");
      }
    }
  } else {
    ignored.push({ file, line: 1, masked: "", reason: "lockfile — integrity hashes are not secrets; generic checks skipped for this file" });
  }

  // 5) Split string concatenation that joins into a known secret prefix
  {
    const re = /(["'`])([A-Za-z0-9_-]{2,})\1\s*\+\s*(["'`])([A-Za-z0-9_-]{2,})\3/g;
    const prefixes = ["sk_live_", "sk_test_", "rk_live_", "ghp_", "gho_", "github_pat_", "AKIA", "ASIA", "AIza", "xoxb-", "xoxp-", "sk-ant-", "sk-proj-"];
    let m;
    while ((m = re.exec(text)) !== null) {
      const joined = m[2] + m[4];
      if (!prefixes.some((p) => joined.startsWith(p) || p.startsWith(joined))) continue;
      const start = m.index;
      const end = start + m[0].length;
      if (overlaps(start, end)) continue;
      addFinding({
        start, end, secretStart: start, secretEnd: end,
        provider: "generic", severity: "review", envName: "SECRET_VALUE",
        kindLabel: "Split string concatenation that joins into a secret prefix — a common way secrets hide from simple scanners. Review the joined value.",
        fix: "Replace the concatenated literal with a single environment variable and rotate the value if the joined string is a real credential.",
      });
    }
  }

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] || a.line - b.line);
  return { findings, ignored };
}

function scanFiles(entries) {
  // entries: [{file, text}]
  const allFindings = [];
  const allIgnored = [];
  const byFile = new Map();
  for (const { file, text } of entries) {
    const r = scanText(file, text);
    byFile.set(file, r);
    allFindings.push(...r.findings);
    allIgnored.push(...r.ignored);
  }
  allFindings.sort((a, b) =>
    SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
    String(a.file).localeCompare(String(b.file)) ||
    a.line - b.line
  );
  const counts = { critical: 0, high: 0, medium: 0, review: 0, info: 0 };
  for (const f of allFindings) counts[f.severity]++;
  return { findings: allFindings, ignored: allIgnored, byFile, counts };
}

function redactText(text, findingsForFile) {
  const actionable = findingsForFile.filter((f) => f.severity !== "info");
  const sorted = [...actionable].sort((a, b) => b._repl.start - a._repl.start);
  let out = text;
  for (const f of sorted) {
    out = out.slice(0, f._repl.start) + f._repl.text + out.slice(f._repl.end);
  }
  return out;
}

function publicFinding(f) {
  const { _secretStart, _secretEnd, _repl, ...pub } = f;
  return pub;
}

function buildReport(result) {
  return {
    tool: "secret-sweeper",
    generatedLocally: true,
    counts: result.counts,
    findings: result.findings.map(publicFinding),
    ignored: result.ignored,
  };
}

function buildPreventionPack(result) {
  const findings = result.findings.filter((f) => f.severity !== "info");
  const envNames = [...new Set(findings.map((f) => f.envName))].sort();
  const leakedFiles = [...new Set(findings.map((f) => String(f.file).replace(/\\/g, "/")))].sort();

  const gitignoreLines = [
    "# Added by Secret Sweeper — keep secrets out of git",
    ".env",
    ".env.*",
    "!.env.example",
    "*.pem",
    "*.key",
    "id_rsa*",
    "credentials.json",
    "service-account*.json",
  ];
  for (const f of leakedFiles) {
    if (!/^\.env/.test(f)) gitignoreLines.push(f);
  }

  const envExample = [
    "# Copy to .env and fill in real values locally. Never commit .env.",
    ...envNames.map((n) => `${n}=`),
    "",
  ].join("\n");

  const preCommit = [
    "# .pre-commit-config.yaml — blocks commits that contain secrets",
    "# Requires: pip install pre-commit && pre-commit install",
    "repos:",
    "  - repo: https://github.com/gitleaks/gitleaks",
    "    rev: v8.21.2 # check the gitleaks releases page for a newer version",
    "    hooks:",
    "      - id: gitleaks",
    "",
  ].join("\n");

  const workflow = [
    "# .github/workflows/secret-sweep.yml — scans every push and pull request",
    "name: Secret Sweep",
    "on: [push, pull_request]",
    "jobs:",
    "  gitleaks:",
    "    runs-on: ubuntu-latest",
    "    steps:",
    "      - uses: actions/checkout@v4",
    "        with:",
    "          fetch-depth: 0",
    "      - uses: gitleaks/gitleaks-action@v2",
    "        env:",
    "          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
    "",
  ].join("\n");

  return {
    ".gitignore.additions": gitignoreLines.join("\n") + "\n",
    ".env.example": envExample,
    ".pre-commit-config.yaml": preCommit,
    ".github/workflows/secret-sweep.yml": workflow,
  };
}

const SecretSweeperCore = {
  scanText,
  scanFiles,
  redactText,
  buildReport,
  buildPreventionPack,
  maskSecret,
  isPlaceholder,
  SEVERITY_ORDER,
};
// === SECRET SWEEPER CORE END ===

export { SecretSweeperCore };

// ---------------- CLI (Node only; not embedded in the browser demo) ----------------
import { readFileSync, writeFileSync, mkdirSync, statSync, readdirSync, existsSync } from "node:fs";
import { join, basename, dirname, resolve, relative } from "node:path";
import { fileURLToPath } from "node:url";

const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "dist", "build", "out", ".next", "coverage", "__pycache__", ".venv", "venv"]);
const BINARY_EXT = /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|mp4|mp3|wav|woff2?|ttf|otf|exe|dll|so|dylib|class|jar|wasm|bin|dat)$/i;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

function gatherFiles(paths) {
  const entries = [];
  const skipped = [];
  function walk(p) {
    let st;
    try { st = statSync(p); } catch { skipped.push(`${p} (not found)`); return; }
    if (st.isDirectory()) {
      for (const name of readdirSync(p).sort()) {
        if (SKIP_DIRS.has(name)) continue;
        walk(join(p, name));
      }
      return;
    }
    if (BINARY_EXT.test(p)) { skipped.push(`${p} (binary)`); return; }
    if (st.size > MAX_FILE_BYTES) { skipped.push(`${p} (over 2 MB)`); return; }
    try {
      const text = readFileSync(p, "utf8");
      if (text.includes("\u0000")) { skipped.push(`${p} (binary content)`); return; }
      entries.push({ file: p, text });
    } catch { skipped.push(`${p} (unreadable)`); }
  }
  for (const p of paths) walk(p);
  return { entries, skipped };
}

function printHuman(result, skipped) {
  const { counts, findings, ignored } = result;
  console.log("Secret Sweeper — local scan (no network, nothing leaves this machine)\n");
  if (findings.length === 0) {
    console.log("No secrets found. Clean to share — still run a history scanner (gitleaks) before making a repo public.");
  } else {
    console.log(`Rotate-first list (${findings.length} finding${findings.length === 1 ? "" : "s"}):`);
    findings.forEach((f, i) => {
      console.log(`\n${i + 1}. [${f.severity.toUpperCase()}] ${f.kind}`);
      console.log(`   ${f.file}:${f.line}  value ${f.masked}  → env ${f.envName}`);
      console.log(`   Rotate: ${f.rotateSteps}${f.rotateUrl ? ` (${f.rotateUrl})` : ""}`);
      console.log(`   Fix: ${f.fix}`);
    });
  }
  console.log(`\nSummary: ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium, ${counts.review} review, ${counts.info} info.`);
  if (ignored.length) {
    console.log(`\nIgnored with reasons (${ignored.length}) — checked and deliberately not flagged:`);
    for (const ig of ignored.slice(0, 30)) {
      console.log(`  - ${ig.file}:${ig.line} ${ig.masked} — ${ig.reason}`);
    }
    if (ignored.length > 30) console.log(`  …and ${ignored.length - 30} more (use --json for the full list)`);
  }
  if (skipped.length) console.log(`\nSkipped: ${skipped.join(", ")}`);
}

function main(argv) {
  const paths = [];
  let json = false;
  let cleanDir = null;
  let packDir = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") json = true;
    else if (a === "--clean") cleanDir = argv[++i];
    else if (a === "--pack") packDir = argv[++i];
    else if (a === "--help" || a === "-h") {
      console.log("Usage: node secret-sweeper.mjs <file-or-dir...> [--json] [--clean <dir>] [--pack <dir>]");
      console.log("  --json        machine-readable report (masked values only)");
      console.log("  --clean <dir> write cleaned copies of affected files to <dir>");
      console.log("  --pack <dir>  write the prevention pack (.gitignore additions, .env.example, pre-commit, Actions workflow)");
      return 0;
    } else if (a.startsWith("--")) {
      console.error(`Unknown option: ${a}`);
      return 2;
    } else paths.push(a);
  }
  if (!paths.length) {
    console.error("Usage: node secret-sweeper.mjs <file-or-dir...> [--json] [--clean <dir>] [--pack <dir>]");
    return 2;
  }

  const { entries, skipped } = gatherFiles(paths);
  const result = scanFiles(entries);

  if (cleanDir) {
    let written = 0;
    for (const { file, text } of entries) {
      const r = result.byFile.get(file);
      if (!r || !r.findings.some((f) => f.severity !== "info")) continue;
      const out = join(cleanDir, basename(file));
      mkdirSync(dirname(resolve(out)), { recursive: true });
      writeFileSync(out, redactText(text, r.findings));
      written++;
    }
    console.log(`Cleaned copies written: ${written} → ${cleanDir}`);
  }
  if (packDir) {
    const pack = buildPreventionPack(result);
    for (const [name, content] of Object.entries(pack)) {
      const out = join(packDir, name);
      mkdirSync(dirname(resolve(out)), { recursive: true });
      writeFileSync(out, content);
    }
    console.log(`Prevention pack written → ${packDir} (.gitignore.additions, .env.example, .pre-commit-config.yaml, .github/workflows/secret-sweep.yml)`);
  }

  if (json) console.log(JSON.stringify(buildReport(result), null, 2));
  else printHuman(result, skipped);

  return result.counts.critical + result.counts.high > 0 ? 1 : 0;
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) process.exit(main(process.argv.slice(2)));
