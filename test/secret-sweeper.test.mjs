import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { SecretSweeperCore } from "../secret-sweeper.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const { scanText, scanFiles, redactText, buildReport, buildPreventionPack, maskSecret } = SecretSweeperCore;

// Fake secrets are assembled at runtime so no valid-shaped credential ever
// sits contiguously in this file (keeps GitHub push protection + dogfood clean).
const FAKE = {
  ghp: "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
  ghPat: "github" + "_pat_" + "11ABCDEFG0aBcDeFgHiJkL_mNoPqRsTuVwXyZ0123456789abcd",
  awsId: "AKIA" + "IOSFODNN7EXAMPLE",
  awsTemp: "ASIA" + "IOSFODNN7EXAMPLE",
  awsSecret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  stripeLive: "sk_" + "live_" + "51H7xK2eZvKYlo2C9aB3dE5f",
  stripeTest: "sk_" + "test_" + "51H7xK2eZvKYlo2C9aB3dE5f",
  stripePk: "pk_" + "live_" + "51H7xK2eZvKYlo2C9aB3dE5f",
  openai: "sk-" + "proj-" + "Ab3dEf6hIjKlMnOpQrStUvWx",
  anthropic: "sk-" + "ant-" + "api03-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789",
  google: "AIza" + "SyD1234567890abcdefghijklmnopqrstuv",
  slack: "xoxb-" + "123456789012-abcdefghijkl",
  privateKey: "-----BEGIN " + "PRIVATE KEY-----",
  cfToken: ("Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789_" + "abcd").slice(0, 40),
  dbUrl: "postgres://appuser:" + "S3cr3tPassw0rd" + "@db.example.internal:5432/appdb",
};

function fakeJwt(role) {
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ role, iss: "supabase", aud: "authenticated" })}.${"c2lnbmF0dXJl"}`;
}

function find(result, provider, severity) {
  return result.findings.find((f) => f.provider === provider && (!severity || f.severity === severity));
}

test("detects GitHub classic PAT as critical", () => {
  const r = scanText("src/config.js", `const t = "${FAKE.ghp}";`);
  const f = find(r, "github", "critical");
  assert.ok(f, "expected critical github finding");
  assert.equal(f.envName, "GITHUB_TOKEN"); // one-letter var name is too short, provider default wins
});

test("GitHub fine-grained PAT is high, classic is critical (severity split)", () => {
  const r = scanText("notes.txt", `token: ${FAKE.ghPat}`);
  assert.ok(find(r, "github", "high"));
});

test("detects AWS long-lived key critical, temporary ASIA high", () => {
  const r = scanText("deploy.sh", `export A=${FAKE.awsId}\nexport B=${FAKE.awsTemp}`);
  assert.ok(find(r, "aws", "critical"));
  assert.ok(find(r, "aws", "high"));
});

test("detects AWS secret access key in an AWS secret field", () => {
  const r = scanText("config.json", `{"aws_secret_access_key": "${FAKE.awsSecret}"}`);
  assert.ok(find(r, "aws", "critical"));
});

test("Stripe live critical, test medium, publishable info", () => {
  const r = scanText("pay.js", `a="${FAKE.stripeLive}"; b="${FAKE.stripeTest}"; c="${FAKE.stripePk}";`);
  assert.ok(find(r, "stripe", "critical"));
  assert.ok(find(r, "stripe", "medium"));
  assert.ok(find(r, "stripe", "info"));
});

test("detects OpenAI and Anthropic keys", () => {
  const r = scanText("ai.js", `x="${FAKE.openai}"; y="${FAKE.anthropic}";`);
  assert.ok(find(r, "openai", "high"));
  assert.ok(find(r, "anthropic", "high"));
});

test("Firebase apiKey in Firebase context is info, not a false alarm", () => {
  const code = `const firebaseConfig = { apiKey: "${FAKE.google}", authDomain: "x.firebaseapp.com" };\ninitializeApp(firebaseConfig);`;
  const r = scanText("src/firebase.js", code);
  const f = find(r, "firebase", "info");
  assert.ok(f);
  assert.match(f.kind, /public by design/);
});

test("Google API key outside Firebase context is medium", () => {
  const r = scanText("server.js", `const k = "${FAKE.google}";`);
  assert.ok(find(r, "google", "medium"));
});

test("Supabase service_role JWT is critical, anon JWT is info with RLS note", () => {
  const svc = scanText("client.js", `const k = "${fakeJwt("service_role")}";`);
  assert.ok(find(svc, "supabase", "critical"));
  const anon = scanText("client.js", `const k = "${fakeJwt("anon")}";`);
  const f = find(anon, "supabase", "info");
  assert.ok(f);
  assert.match(f.kind, /Row Level Security/);
});

test("detects private key block", () => {
  const r = scanText("key.pem", `${FAKE.privateKey}\nMIIBfakekeymaterial\n-----END PRIVATE KEY-----`);
  assert.ok(find(r, "private-key", "critical"));
});

test("detects connection string password as critical, redacts only the password", () => {
  const text = `DATABASE_URL=${FAKE.dbUrl}`;
  const r = scanText(".env", text);
  const f = find(r, "connection-string", "critical");
  assert.ok(f);
  const cleaned = redactText(text, r.findings);
  assert.ok(!cleaned.includes("S3cr3tPassw0rd"));
  assert.ok(cleaned.includes("postgres://appuser:"));
  assert.ok(cleaned.includes("@db.example.internal"));
});

test("detects Slack token and Discord webhook", () => {
  const r = scanText("bot.js", `a="${FAKE.slack}"; b="https://discord.com/api/webhooks/123456789012345678/Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789abcdEF";`);
  assert.ok(find(r, "slack", "high"));
  assert.ok(find(r, "discord", "medium"));
});

test("Cloudflare token next to a Cloudflare reference is critical", () => {
  const r = scanText("chat-log.txt", `here is my cloudflare api token: ${FAKE.cfToken} please deploy`);
  assert.ok(find(r, "cloudflare", "critical"));
});

test("wrangler.toml [vars] secret gets the wrangler secret put fix", () => {
  const toml = `name = "my-worker"\n[vars]\nAPI_SECRET = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789"\nPUBLIC_NAME = "hello"\n`;
  const r = scanText("wrangler.toml", toml);
  const f = r.findings.find((x) => x.severity === "high" && /wrangler/i.test(x.kind));
  assert.ok(f, "expected wrangler [vars] finding");
  assert.match(f.fix, /wrangler secret put/);
  assert.ok(!r.findings.some((x) => x.masked.includes("hell")), "public var must not be flagged");
});

test(".env secret assignment is flagged; .env placeholder is ignored with reason", () => {
  const env = `STRIPE_SECRET_KEY=${FAKE.stripeLive}\nOPENAI_API_KEY=your_api_key_here\nDEBUG=true\n`;
  const r = scanText(".env", env);
  assert.ok(r.findings.length >= 1);
  assert.ok(r.ignored.some((i) => /placeholder/i.test(i.reason)));
});

test("generic hard-coded password in JS is flagged and redacted to process.env", () => {
  const code = `const config = { password: "Xk9$mQ2vLp7wR4zN" };`;
  const r = scanText("src/config.js", code);
  const f = r.findings[0];
  assert.ok(f);
  const cleaned = redactText(code, r.findings);
  assert.ok(cleaned.includes("process.env.PASSWORD"));
  assert.ok(!cleaned.includes("Xk9$mQ2vLp7wR4zN"));
});

test("split string concatenation joining into a secret prefix is review", () => {
  const code = `const k = "sk_" + "live_Ab3dEf6hIjKlMnOp";`;
  const r = scanText("src/pay.js", code);
  assert.ok(r.findings.some((f) => f.severity === "review" && /[Ss]plit/.test(f.kind)));
});

test("traps: UUID, SHA hash, placeholders and env references are not flagged", () => {
  const code = [
    `const id = "550e8400-e29b-41d4-a716-446655440000";`,
    `const sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";`,
    `const apiKey = "your_api_key_here";`,
    `const token = process.env.MY_TOKEN;`,
    `const secret = "changeme";`,
  ].join("\n");
  const r = scanText("src/app.js", code);
  assert.equal(r.findings.filter((f) => f.severity !== "info").length, 0, JSON.stringify(r.findings));
  assert.ok(r.ignored.length >= 2, "traps should be listed with reasons");
});

test("lockfile integrity hashes are ignored, not flagged", () => {
  const lock = JSON.stringify({ packages: { "": { name: "x" }, "node_modules/y": { integrity: "sha512-abcDEF1234567890+/abcDEF1234567890+/abcDEF1234567890+/abcDEF1234567890+/abcDEF1234567890+/abcDEF1234567890+/abcd==" } } });
  const r = scanText("package-lock.json", lock);
  assert.equal(r.findings.length, 0);
  assert.ok(r.ignored.some((i) => /lockfile/i.test(i.reason)));
});

test("test fixture paths are suppressed into the ignored list", () => {
  const r = scanText("test/fixtures/leaky.js", `const t = "${FAKE.ghp}";`);
  assert.equal(r.findings.length, 0);
  assert.ok(r.ignored.some((i) => /fixture/i.test(i.reason)));
});

test("masked previews and JSON report never contain a full secret", () => {
  const r = scanFiles([{ file: "a.js", text: `x="${FAKE.stripeLive}"; y="${FAKE.ghp}";` }]);
  const report = JSON.stringify(buildReport(r));
  assert.ok(!report.includes(FAKE.stripeLive));
  assert.ok(!report.includes(FAKE.ghp));
  assert.equal(maskSecret(FAKE.stripeLive), FAKE.stripeLive.slice(0, 4) + "…" + FAKE.stripeLive.slice(-2));
});

test("rotate-first ordering: critical before high before info", () => {
  const r = scanFiles([
    { file: "a.js", text: `p="${FAKE.stripePk}";` },
    { file: "b.js", text: `s="${FAKE.stripeLive}"; o="${FAKE.openai}";` },
  ]);
  const sevs = r.findings.map((f) => f.severity);
  assert.equal(sevs[0], "critical");
  assert.equal(sevs[sevs.length - 1], "info");
});

test("every non-info finding carries rotation guidance", () => {
  const r = scanFiles([{ file: "a.js", text: `s="${FAKE.stripeLive}"; g="${FAKE.ghp}";` }]);
  for (const f of r.findings) {
    assert.ok(f.rotateSteps && f.rotateSteps.length > 20, f.kind);
    assert.ok(f.fix && f.fix.length > 20, f.kind);
  }
  assert.ok(find(r, "stripe").rotateUrl.includes("stripe.com"));
  assert.ok(find(r, "github").rotateUrl.includes("github.com"));
});

test("prevention pack contains gitignore, env example, pre-commit and workflow", () => {
  const r = scanFiles([{ file: "src/pay.js", text: `s="${FAKE.stripeLive}";` }, { file: ".env", text: `OPENAI_API_KEY=${FAKE.openai}\n` }]);
  const pack = buildPreventionPack(r);
  assert.match(pack[".gitignore.additions"], /\.env/);
  assert.match(pack[".gitignore.additions"], /src\/pay\.js/);
  assert.match(pack[".env.example"], /STRIPE_SECRET_KEY=/);
  assert.match(pack[".env.example"], /OPENAI_API_KEY=/);
  assert.match(pack[".pre-commit-config.yaml"], /gitleaks/);
  assert.match(pack[".github/workflows/secret-sweep.yml"], /gitleaks-action/);
  const all = Object.values(pack).join("\n");
  assert.ok(!all.includes(FAKE.stripeLive) && !all.includes(FAKE.openai), "pack must not contain secret values");
});

test("cleaned copy keeps code shape and removes every secret", () => {
  const code = `const stripe = require("stripe")("${FAKE.stripeLive}");\nconst gh = "${FAKE.ghp}";\n`;
  const r = scanText("src/pay.js", code);
  const cleaned = redactText(code, r.findings);
  assert.ok(!cleaned.includes(FAKE.stripeLive) && !cleaned.includes(FAKE.ghp));
  assert.match(cleaned, /process\.env\./);
  assert.match(cleaned, /require\("stripe"\)/);
});

test("clean sample produces zero findings", () => {
  const code = `const key = process.env.OPENAI_API_KEY;\nconst id = "550e8400-e29b-41d4-a716-446655440000";\nconsole.log("hello");`;
  const r = scanText("src/clean.js", code);
  assert.equal(r.findings.length, 0);
});

test("CLI: exit 1 on critical, writes cleaned copy and pack, JSON has no raw secret", () => {
  const dir = mkdtempSync(join(tmpdir(), "sweeper-"));
  const proj = join(dir, "proj");
  mkdirSync(proj, { recursive: true });
  writeFileSync(join(proj, "pay.js"), `const s = "${FAKE.stripeLive}";\n`);
  const cleanDir = join(dir, "clean");
  const packDir = join(dir, "pack");
  let code = 0;
  let out = "";
  try {
    out = execFileSync("node", [join(root, "secret-sweeper.mjs"), proj, "--clean", cleanDir, "--pack", packDir, "--json"], { encoding: "utf8" });
  } catch (e) {
    code = e.status;
    out = e.stdout || "";
  }
  assert.equal(code, 1);
  assert.ok(!out.includes(FAKE.stripeLive), "CLI JSON must not print the raw secret");
  const cleaned = readFileSync(join(cleanDir, "pay.js"), "utf8");
  assert.ok(!cleaned.includes(FAKE.stripeLive));
  assert.ok(existsSync(join(packDir, ".env.example")));
  assert.ok(existsSync(join(packDir, ".github", "workflows", "secret-sweep.yml")));
});

test("CLI: exit 0 on a clean directory", () => {
  const dir = mkdtempSync(join(tmpdir(), "sweeper-clean-"));
  writeFileSync(join(dir, "ok.js"), `const k = process.env.API_KEY;\n`);
  const out = execFileSync("node", [join(root, "secret-sweeper.mjs"), dir], { encoding: "utf8" });
  assert.match(out, /No secrets found/);
});

test("dogfood: Secret Sweeper finds no critical/high secrets in its own repo", () => {
  const files = ["secret-sweeper.mjs", "index.html", "README.md", "package.json", "scripts/build-demo.mjs", "scripts/demo-template.html"];
  const entries = files.map((f) => ({ file: f, text: readFileSync(join(root, f), "utf8") }));
  const r = scanFiles(entries);
  const bad = r.findings.filter((f) => f.severity === "critical" || f.severity === "high");
  assert.equal(bad.length, 0, JSON.stringify(bad.map((f) => `${f.file}:${f.line} ${f.kind} ${f.masked}`), null, 2));
});
