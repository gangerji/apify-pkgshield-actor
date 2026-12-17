// PkgShield core logic ported from Cloudflare Worker (x402 payment excluded).
// Upstream fetches are allowlisted to npm/PyPI/OSV only (SSRF guard kept).

const UA = "PkgShield-Apify-Actor/1.1";
// Only these upstream hosts may ever be fetched (SSRF allowlist).
const ALLOWED_HOSTS = new Set(["registry.npmjs.org", "api.npmjs.org", "pypi.org", "api.osv.dev"]);
const UPSTREAM_TIMEOUT_MS = 5000;

// ---------- popular packages (slopsquat reference set) ----------
const POPULAR_NPM = [
  "react","react-dom","react-router","react-router-dom","redux","lodash","express","axios","chalk",
  "commander","debug","moment","underscore","async","fs-extra","glob","yargs","uuid","dotenv","cors",
  "typescript","webpack","eslint","prettier","jest","mocha","vue","next","nuxt","svelte","jquery",
  "bootstrap","tailwindcss","vite","rollup","socket.io","mongoose","mongodb","pg","mysql2","redis",
  "jsonwebtoken","bcrypt","passport","multer","nodemon","pm2","inquirer","ora","semver","minimist",
  "mkdirp","rimraf","tslib","rxjs","core-js","prop-types","styled-components","mobx","graphql",
  "three","d3","chart.js","zone.js","regenerator-runtime","body-parser","cookie-parser","morgan",
  "helmet","winston","pino","zod","joi","ajv","dayjs","date-fns","classnames","nanoid","ws","sharp",
  "puppeteer","playwright","electron","prisma","drizzle-orm","knex","sequelize","typeorm","fastify",
  "koa","hapi","@angular/core","@babel/core","@types/node","@nestjs/core",
];
const POPULAR_PYPI = [
  "requests","numpy","pandas","django","flask","fastapi","sqlalchemy","pytest","setuptools","pip",
  "wheel","urllib3","certifi","idna","charset-normalizer","boto3","botocore","cryptography","pillow",
  "matplotlib","scipy","scikit-learn","tensorflow","torch","transformers","openai","anthropic",
  "pydantic","uvicorn","gunicorn","celery","redis","psycopg2","psycopg2-binary","pymysql","mysqlclient",
  "beautifulsoup4","lxml","selenium","scrapy","pyyaml","click","jinja2","werkzeug","itsdangerous",
  "markupsafe","packaging","typing-extensions","attrs","pluggy","iniconfig","coverage","black",
  "flake8","mypy","tox","virtualenv","httpx","aiohttp","websockets","grpcio","protobuf","google-auth",
  "azure-core","paramiko","fabric","ansible","docker","kubernetes","tweepy","praw","nltk","spacy",
  "gensim","opencv-python","pygame","streamlit","gradio","langchain","sqlmodel","alembic","marshmallow",
  "python-dotenv","loguru","tqdm","rich","typer","poetry","pipenv","uv","ruff","pylint",
];


async function mapLimit(items, limit, fn) {
  const out = new Array(items.length);
  let i = 0;
  async function worker() {
    while (i < items.length) { const idx = i++; out[idx] = await fn(items[idx], idx); }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}


const NPM_NAME_RE = /^(@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/;
const PYPI_NAME_RE = /^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$/;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9.!+_-]*$/;

function validateEcosystem(v) {
  const eco = String(v ?? "").trim().toLowerCase();
  if (eco !== "npm" && eco !== "pypi") throw new Error('ecosystem must be "npm" or "pypi"');
  return eco;
}
function validateName(ecosystem, v) {
  const name = String(v ?? "").trim();
  if (!name || name.length > 214) throw new Error("package name required (max 214 chars)");
  if (ecosystem === "npm") {
    const lower = name.toLowerCase();
    if (!NPM_NAME_RE.test(lower)) throw new Error(`invalid npm package name: ${name}`);
    return lower;
  }
  if (!PYPI_NAME_RE.test(name)) throw new Error(`invalid PyPI package name: ${name}`);
  return name;
}
function validateVersion(v) {
  if (v === undefined || v === null || v === "") return null;
  const s = String(v).trim();
  if (s.length > 64 || !VERSION_RE.test(s)) throw new Error(`invalid version string: ${v}`);
  return s;
}
function validateDisallow(v) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > 20) throw new Error("disallow_licenses must be an array of up to 20 strings");
  return v.map((x) => {
    const s = String(x ?? "").trim();
    if (!s || s.length > 64 || !/^[A-Za-z0-9 .+_-]+$/.test(s)) throw new Error(`invalid license identifier: ${x}`);
    return s;
  });
}
function validateCheckPackage(p) {
  const ecosystem = validateEcosystem(p?.ecosystem);
  return {
    ecosystem,
    name: validateName(ecosystem, p?.name),
    version: validateVersion(p?.version),
    disallow_licenses: validateDisallow(p?.disallow_licenses),
  };
}
function validateSlopsquat(p) {
  const defaultEco = p?.ecosystem ? validateEcosystem(p.ecosystem) : "npm";
  const pkgs = p?.packages;
  if (!Array.isArray(pkgs) || pkgs.length < 1 || pkgs.length > 20)
    throw new Error("packages array required (1-20 entries)");
  const items = pkgs.map((entry) => {
    if (typeof entry === "string") return { ecosystem: defaultEco, name: validateName(defaultEco, entry) };
    const ecosystem = entry?.ecosystem ? validateEcosystem(entry.ecosystem) : defaultEco;
    return { ecosystem, name: validateName(ecosystem, entry?.name) };
  });
  return { ecosystem: defaultEco, packages: items };
}
function cleanVersionSpec(spec) {
  // Extract a concrete version from a range spec, or null if not pinned.
  const s = String(spec ?? "").trim();
  const m = s.match(/(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?|\d+\.\d+|\d+)/);
  if (!m) return null;
  if (/^(file:|git|https?:|link:|workspace:|npm:)/i.test(s)) return null;
  return m[1];
}
function parseManifest(manifestType, content) {
  const deps = [];
  if (manifestType === "package.json") {
    let parsed;
    try { parsed = JSON.parse(content); } catch { throw new Error("content is not valid JSON for package.json"); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
      throw new Error("package.json content must be a JSON object");
    for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
      const block = parsed[field];
      if (!block || typeof block !== "object") continue;
      for (const [name, spec] of Object.entries(block)) {
        try { validateName("npm", name); } catch { continue; }
        deps.push({ ecosystem: "npm", name: name.toLowerCase(), version: cleanVersionSpec(spec), spec: String(spec) });
      }
    }
  } else {
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.split("#")[0].split(";")[0].trim();
      if (!line || line.startsWith("-")) continue;
      const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])(\[[^\]]*\])?\s*(.*)$/);
      if (!m) continue;
      const name = m[1];
      if (!PYPI_NAME_RE.test(name)) continue;
      deps.push({ ecosystem: "pypi", name, version: cleanVersionSpec(m[3] || ""), spec: (m[3] || "").trim() || null });
    }
  }
  // Dedupe by ecosystem+name, first occurrence wins.
  const seen = new Set();
  return deps.filter((d) => {
    const k = `${d.ecosystem}:${d.name.toLowerCase()}`;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  });
}
function validateAuditManifest(p) {
  const manifestType = String(p?.manifest_type ?? "").trim();
  if (manifestType !== "package.json" && manifestType !== "requirements.txt")
    throw new Error('manifest_type must be "package.json" or "requirements.txt"');
  const content = p?.content;
  if (typeof content !== "string" || !content.trim()) throw new Error("content (manifest text) required");
  if (content.length > 200000) throw new Error("content too large (max 200000 chars)");
  const deps = parseManifest(manifestType, content); // parse errors are 400 pre-payment
  if (!deps.length) throw new Error("no dependencies found in manifest content");
  return {
    manifest_type: manifestType, content,
    disallow_licenses: validateDisallow(p?.disallow_licenses),
    deps,
  };
}
function validateInstallRisk(p) {
  const ecosystem = validateEcosystem(p?.ecosystem);
  return { ecosystem, name: validateName(ecosystem, p?.name), version: validateVersion(p?.version) };
}
function validateToolInput(name, args) {
  if (name === "check_package_trust") return validateCheckPackage(args || {});
  if (name === "detect_slopsquatting") return validateSlopsquat(args || {});
  if (name === "audit_dependency_manifest") return validateAuditManifest(args || {});
  if (name === "check_install_risk") return validateInstallRisk(args || {});
  throw new Error(`unknown tool: ${name}`);
}
const PATH_TO_TOOL = {
  "/v1/check-package": "check_package_trust",
  "/v1/check-slopsquat": "detect_slopsquatting",
  "/v1/audit-manifest": "audit_dependency_manifest",
  "/v1/check-install-risk": "check_install_risk",
};
const TOOL_TO_PATH = Object.fromEntries(Object.entries(PATH_TO_TOOL).map(([p, t]) => [t, p]));

// ---------- upstream fetch (allowlist only) ----------
async function fetchAllowed(url, opts = {}) {
  let current = url;
  for (let hop = 0; hop <= 3; hop++) {
    const u = new URL(current);
    if (u.protocol !== "https:" || !ALLOWED_HOSTS.has(u.hostname))
      throw new Error(`blocked upstream host: ${u.hostname}`);
    const resp = await fetch(current, {
      ...opts,
      redirect: "manual",
      headers: { "User-Agent": UA, Accept: "application/json", ...(opts.headers || {}) },
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    const loc = resp.headers.get("location");
    if ([301, 302, 303, 307, 308].includes(resp.status) && loc && hop < 3) {
      current = new URL(loc, current).toString();
      continue;
    }
    return resp;
  }
  throw new Error("too many upstream redirects");
}
async function fetchJson(url, opts = {}) {
  const resp = await fetchAllowed(url, opts);
  if (resp.status === 404) return { status: 404, data: null };
  if (!resp.ok) throw new Error(`upstream HTTP ${resp.status} for ${new URL(url).hostname}`);
  return { status: resp.status, data: await resp.json() };
}

// ---------- slopsquat similarity ----------
function levenshtein(a, b) {
  if (a === b) return 0;
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 3) return Math.abs(m - n); // >2 is all we need to know
  let prev = Array.from({ length: n + 1 }, (_, j) => j);
  for (let i = 1; i <= m; i++) {
    const cur = [i];
    for (let j = 1; j <= n; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    }
    prev = cur;
  }
  return prev[n];
}
function squashed(s) { return s.toLowerCase().replace(/[-_.]/g, ""); }
function closestPopular(ecosystem, name) {
  const list = ecosystem === "npm" ? POPULAR_NPM : POPULAR_PYPI;
  const lower = name.toLowerCase();
  const unscoped = lower.includes("/") ? lower.split("/").pop() : lower;
  let best = null, bestDist = Infinity;
  for (const pop of list) {
    const p = pop.toLowerCase();
    let d = Math.min(levenshtein(lower, p), levenshtein(unscoped, p.includes("/") ? p.split("/").pop() : p));
    if (d > 0 && squashed(lower) === squashed(p)) d = 1; // separator-only difference
    if (d < bestDist) { bestDist = d; best = pop; if (d === 0) break; }
  }
  return { closest: best, distance: bestDist, exact: bestDist === 0 };
}

// ---------- license ----------
function licenseCategory(spdx) {
  if (!spdx) return "unknown";
  const s = spdx.toUpperCase();
  if (/\b(AGPL|GPL|LGPL|MPL|EPL|EUPL|CDDL|SSPL|BUSL)\b|GPL-|LGPL-|AGPL-|MPL-|EPL-/.test(s)) return "copyleft";
  if (/\b(MIT|ISC|BSD|APACHE|ZLIB|UNLICENSE|CC0|0BSD|PYTHON|PSF|BSL)\b|APACHE-|BSD-/.test(s)) return "permissive";
  if (/PROPRIETARY|COMMERCIAL|UNLICENSED/.test(s)) return "proprietary";
  return "unknown";
}
function licenseViolation(spdx, category, disallow) {
  if (!disallow.length) return false;
  const hay = `${spdx || ""} ${category}`.toLowerCase();
  return disallow.some((d) => {
    const needle = d.toLowerCase();
    return hay === needle || hay.split(/[\s()]+/).some((tok) => tok === needle || tok.startsWith(needle + "-") || tok.startsWith(needle));
  });
}
const PYPI_CLASSIFIER_LICENSES = [
  [/MIT License/i, "MIT"], [/Apache Software License/i, "Apache-2.0"],
  [/BSD License/i, "BSD-3-Clause"], [/GNU General Public License v3/i, "GPL-3.0"],
  [/GNU General Public License v2/i, "GPL-2.0"], [/GNU Lesser General Public License/i, "LGPL-3.0"],
  [/GNU Affero General Public License/i, "AGPL-3.0"], [/Mozilla Public License 2/i, "MPL-2.0"],
  [/ISC License/i, "ISC"], [/Python Software Foundation License/i, "PSF-2.0"],
];

// ---------- registry lookups ----------
function ageDays(iso) {
  if (!iso) return null;
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return null;
  return Math.max(0, Math.floor((Date.now() - t) / 86400000));
}
async function fetchNpmMeta(name) {
  const { status, data } = await fetchJson(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
  if (status === 404 || !data) return { exists: false };
  const latest = data["dist-tags"]?.latest || null;
  const latestMeta = (latest && data.versions?.[latest]) || {};
  let lic = data.license ?? latestMeta.license ?? null;
  if (Array.isArray(lic)) lic = lic.map((x) => (typeof x === "string" ? x : x?.type)).filter(Boolean).join(" OR ") || null;
  else if (lic && typeof lic === "object") lic = lic.type || null;
  const deprecatedRaw = latestMeta.deprecated ?? data.deprecated ?? null;
  return {
    exists: true,
    latest_version: latest,
    published_age_days: ageDays(data.time?.created),
    maintainers_count: Array.isArray(data.maintainers) ? data.maintainers.length : null,
    deprecated: !!deprecatedRaw,
    license_spdx: lic ? String(lic) : null,
  };
}
async function fetchNpmDownloads(name) {
  try {
    const { status, data } = await fetchJson(`https://api.npmjs.org/downloads/point/last-month/${encodeURIComponent(name)}`);
    if (status === 404 || !data || typeof data.downloads !== "number") return null;
    return data.downloads;
  } catch { return null; }
}
async function fetchPypiMeta(name) {
  const { status, data } = await fetchJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  if (status === 404 || !data?.info) return { exists: false };
  const info = data.info;
  let earliest = null;
  for (const files of Object.values(data.releases || {})) {
    for (const f of files || []) {
      const t = f.upload_time_iso_8601 || f.upload_time;
      if (t && (!earliest || t < earliest)) earliest = t;
    }
  }
  if (!earliest && Array.isArray(data.urls) && data.urls[0])
    earliest = data.urls[0].upload_time_iso_8601 || data.urls[0].upload_time || null;
  let lic = info.license && info.license.trim() && info.license.trim().length <= 64 ? info.license.trim() : null;
  if (!lic && Array.isArray(info.classifiers)) {
    for (const c of info.classifiers) {
      const hit = PYPI_CLASSIFIER_LICENSES.find(([re]) => re.test(c));
      if (hit) { lic = hit[1]; break; }
    }
  }
  const people = new Set();
  for (const v of [info.author, info.maintainer]) if (v && String(v).trim()) people.add(String(v).trim().toLowerCase());
  const inactive = Array.isArray(info.classifiers) &&
    info.classifiers.some((c) => /Development Status :: 7 - Inactive/i.test(c));
  const allYanked = Array.isArray(data.urls) && data.urls.length > 0 && data.urls.every((u) => u.yanked);
  return {
    exists: true,
    latest_version: info.version || null,
    published_age_days: ageDays(earliest),
    maintainers_count: people.size || null,
    deprecated: !!(inactive || allYanked),
    license_spdx: lic,
  };
}
async function fetchMeta(ecosystem, name) {
  return ecosystem === "npm" ? fetchNpmMeta(name) : fetchPypiMeta(name);
}

// ---------- OSV ----------
function osvEcosystem(ecosystem) { return ecosystem === "npm" ? "npm" : "PyPI"; }
function severityOf(vuln) {
  const ds = String(vuln?.database_specific?.severity || "").toUpperCase();
  if (["CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW"].includes(ds))
    return ds === "MODERATE" ? "MEDIUM" : ds;
  for (const s of vuln?.severity || []) {
    const num = parseFloat(s?.score);
    if (!Number.isNaN(num)) return num >= 9 ? "CRITICAL" : num >= 7 ? "HIGH" : num >= 4 ? "MEDIUM" : "LOW";
  }
  return "MEDIUM"; // unknown severity: count conservatively as medium, stated in summary note
}
function fixedInOf(vuln) {
  for (const aff of vuln?.affected || [])
    for (const range of aff.ranges || [])
      for (const ev of range.events || []) if (ev.fixed) return String(ev.fixed);
  return null;
}
function summarizeVulns(vulns) {
  const out = { total: 0, critical: 0, high: 0, medium: 0, low: 0, advisories: [] };
  for (const v of vulns || []) {
    const sev = severityOf(v);
    out.total++;
    out[sev.toLowerCase()]++;
    if (out.advisories.length < 20) {
      out.advisories.push({
        id: v.id || null, severity: sev,
        summary: String(v.summary || v.details || "").slice(0, 300) || null,
        fixed_in: fixedInOf(v),
      });
    }
  }
  return out;
}
async function osvQuery(ecosystem, name, version) {
  const body = { package: { name, ecosystem: osvEcosystem(ecosystem) } };
  if (version) body.version = version;
  const { data } = await fetchJson("https://api.osv.dev/v1/query", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
  });
  return data?.vulns || [];
}
async function osvQueryBatch(deps) {
  const queries = deps.map((d) => {
    const q = { package: { name: d.name, ecosystem: osvEcosystem(d.ecosystem) } };
    if (d.version) q.version = d.version;
    return q;
  });
  const { data } = await fetchJson("https://api.osv.dev/v1/querybatch", {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ queries }),
  });
  return Array.isArray(data?.results) ? data.results : deps.map(() => ({}));
}

// ---------- tool: check_package_trust ----------
function slopsquatAssessment(ecosystem, name, meta, monthlyDownloads) {
  const { closest, distance, exact } = closestPopular(ecosystem, name);
  const reasons = [];
  if (exact) return { level: "none", similar_popular_packages: [], reasons: [`exact match with popular package "${closest}"`], closest, distance };
  const similar = distance <= 2;
  if (similar) reasons.push(`name is edit-distance ${distance} from popular package "${closest}"`);
  if (!meta.exists) reasons.push("package does not exist in the registry");
  if (meta.exists && meta.published_age_days !== null && meta.published_age_days < 30)
    reasons.push(`published only ${meta.published_age_days} day(s) ago (<30)`);
  if (ecosystem === "npm" && meta.exists && monthlyDownloads !== null && monthlyDownloads < 1000)
    reasons.push(`low monthly downloads (${monthlyDownloads})`);
  let level = "none";
  if (similar && (!meta.exists ||
      (meta.published_age_days !== null && meta.published_age_days < 30) ||
      (monthlyDownloads !== null && monthlyDownloads < 1000))) level = "high";
  else if (similar) level = "medium";
  else if (meta.exists && meta.published_age_days !== null && meta.published_age_days < 30 &&
      monthlyDownloads !== null && monthlyDownloads < 1000) level = "low";
  return {
    level,
    similar_popular_packages: similar ? [{ name: closest, edit_distance: distance }] : [],
    reasons, closest, distance,
  };
}
async function checkPackageTrust(input) {
  const { ecosystem, name, version, disallow_licenses } = input;
  const [meta, monthlyDownloads] = await Promise.all([
    fetchMeta(ecosystem, name),
    ecosystem === "npm" ? fetchNpmDownloads(name) : Promise.resolve(null),
  ]);
  const checkedVersion = version || meta.latest_version || null;
  let vulns = { total: 0, critical: 0, high: 0, medium: 0, low: 0, advisories: [] };
  let osvError = null;
  if (meta.exists) {
    try { vulns = summarizeVulns(await osvQuery(ecosystem, name, checkedVersion)); }
    catch (e) { osvError = e.message; }
  }
  const spdx = meta.exists ? meta.license_spdx : null;
  const category = licenseCategory(spdx);
  const violation = meta.exists && licenseViolation(spdx, category, disallow_licenses);
  const slop = slopsquatAssessment(ecosystem, name, meta, monthlyDownloads);

  let risk = 0;
  if (!meta.exists) risk = 100;
  else {
    risk += Math.min(60, vulns.critical * 40 + vulns.high * 25 + vulns.medium * 10 + vulns.low * 3);
    risk += { high: 40, medium: 20, low: 5, none: 0 }[slop.level];
    if (meta.published_age_days !== null && meta.published_age_days < 30) risk += 20;
    else if (meta.published_age_days !== null && meta.published_age_days < 90) risk += 10;
    if (ecosystem === "npm" && monthlyDownloads !== null) {
      if (monthlyDownloads < 100) risk += 20;
      else if (monthlyDownloads < 1000) risk += 10;
    }
    if (meta.maintainers_count !== null && meta.maintainers_count <= 1) risk += 5;
    if (meta.deprecated) risk += 20;
    if (violation) risk += 40;
    else if (category === "unknown") risk += 10;
    risk = Math.min(100, risk);
  }
  let decision;
  if (!meta.exists || vulns.critical > 0 || violation) decision = "BLOCK";
  else if (risk >= 30 || vulns.high > 0 || slop.level === "high" || slop.level === "medium" || meta.deprecated) decision = "CAUTION";
  else decision = "SAFE";

  return {
    ecosystem, name, version: checkedVersion, requested_version: version,
    exists: meta.exists,
    latest_version: meta.exists ? meta.latest_version : null,
    published_age_days: meta.exists ? meta.published_age_days : null,
    monthly_downloads: ecosystem === "npm" ? monthlyDownloads : null,
    maintainers_count: meta.exists ? meta.maintainers_count : null,
    deprecated: meta.exists ? meta.deprecated : null,
    slopsquat_risk: { level: slop.level, similar_popular_packages: slop.similar_popular_packages, reasons: slop.reasons },
    vulnerabilities: vulns,
    ...(osvError ? { vulnerabilities_error: osvError } : {}),
    license: { spdx: spdx || null, category, policy_violation: violation },
    risk_score: risk,
    decision,
    checked_at: new Date().toISOString(),
  };
}

// ---------- tool: detect_slopsquatting ----------
async function detectSlopsquatting(input) {
  const results = await mapLimit(input.packages, 5, async ({ ecosystem, name }) => {
    let meta, monthlyDownloads = null, error = null;
    try {
      [meta, monthlyDownloads] = await Promise.all([
        fetchMeta(ecosystem, name),
        ecosystem === "npm" ? fetchNpmDownloads(name) : Promise.resolve(null),
      ]);
    } catch (e) { meta = { exists: false }; error = e.message; }
    const slop = slopsquatAssessment(ecosystem, name, meta, monthlyDownloads);
    const reasons = [...slop.reasons];
    if (error) reasons.push(`registry lookup failed: ${error}`);
    let decision;
    if (!meta.exists && slop.distance <= 2) decision = "BLOCK";
    else if (!meta.exists) decision = "CAUTION";
    else if (slop.level === "high" || slop.level === "medium") decision = "CAUTION";
    else if (meta.published_age_days !== null && meta.published_age_days < 30) {
      decision = "CAUTION"; reasons.push("very recently published package");
    } else decision = "SAFE";
    return {
      ecosystem, name,
      exists: meta.exists,
      published_age_days: meta.exists ? meta.published_age_days : null,
      monthly_downloads: ecosystem === "npm" ? monthlyDownloads : null,
      closest_popular: slop.closest,
      edit_distance: slop.distance,
      decision, reasons,
    };
  });
  const summary = { total: results.length, safe: 0, caution: 0, block: 0 };
  for (const r of results) summary[r.decision.toLowerCase()]++;
  return { summary, results, checked_at: new Date().toISOString() };
}

// ---------- tool: audit_dependency_manifest ----------
async function auditManifest(input) {
  const allDeps = input.deps;
  const deps = allDeps.slice(0, 50);
  const truncated = allDeps.length > 50;

  // OSV batch first; detail query only for packages the batch flags.
  let batchResults = null, osvError = null;
  try { batchResults = await osvQueryBatch(deps); }
  catch (e) { osvError = e.message; }

  const findings = await mapLimit(deps, 5, async (dep, idx) => {
    let meta = { exists: false }, metaError = null;
    try { meta = await fetchMeta(dep.ecosystem, dep.name); }
    catch (e) { metaError = e.message; }

    let vulnSummary = { total: 0, critical: 0, high: 0, medium: 0, low: 0, advisories: [] };
    const batchVulns = batchResults?.[idx]?.vulns || [];
    if (osvError) {
      try { vulnSummary = summarizeVulns(await osvQuery(dep.ecosystem, dep.name, dep.version)); }
      catch { /* keep zero, surfaced via osv_error */ }
    } else if (batchVulns.length) {
      try { vulnSummary = summarizeVulns(await osvQuery(dep.ecosystem, dep.name, dep.version)); }
      catch { vulnSummary = { ...vulnSummary, total: batchVulns.length, medium: batchVulns.length }; }
    }
    const highest = vulnSummary.critical ? "CRITICAL" : vulnSummary.high ? "HIGH"
      : vulnSummary.medium ? "MEDIUM" : vulnSummary.low ? "LOW" : null;

    const spdx = meta.exists ? meta.license_spdx : null;
    const category = licenseCategory(spdx);
    const violation = meta.exists && licenseViolation(spdx, category, input.disallow_licenses);
    const slop = slopsquatAssessment(dep.ecosystem, dep.name, meta, null);
    const slopsquatFlag = !slop.reasons.some((r) => r.startsWith("exact match")) &&
      (slop.level === "high" || slop.level === "medium");

    let action;
    if ((!meta.exists && slop.distance <= 2) || vulnSummary.critical > 0 || violation) action = "REMOVE_OR_REPLACE";
    else if (vulnSummary.total > 0 && vulnSummary.advisories.some((a) => a.fixed_in)) action = "UPGRADE";
    else if (!meta.exists || vulnSummary.total > 0 || slopsquatFlag || category === "unknown" || metaError) action = "REVIEW";
    else action = "KEEP";

    return {
      name: dep.name, ecosystem: dep.ecosystem,
      version: dep.version, spec: dep.spec ?? null,
      exists: meta.exists,
      vulnerabilities_count: vulnSummary.total,
      highest_severity: highest,
      advisories: vulnSummary.advisories,
      license: spdx || "unknown",
      license_category: category,
      license_policy_violation: violation,
      slopsquat_flag: slopsquatFlag,
      action,
      ...(metaError ? { registry_error: metaError } : {}),
    };
  });

  const vulnerable = findings.filter((f) => f.vulnerabilities_count > 0).length;
  const licenseViolations = findings.filter((f) => f.license_policy_violation).length;
  const slopsquatSuspects = findings.filter((f) => f.slopsquat_flag).length;
  const overall = findings.some((f) => f.action === "REMOVE_OR_REPLACE") ? "BLOCK"
    : findings.some((f) => f.action !== "KEEP") ? "CAUTION" : "SAFE";
  return {
    manifest_type: input.manifest_type,
    truncated,
    total_parsed: allDeps.length,
    summary: {
      total_packages: deps.length,
      vulnerable_packages: vulnerable,
      license_violations: licenseViolations,
      slopsquat_suspects: slopsquatSuspects,
      overall_decision: overall,
    },
    findings,
    ...(osvError ? { osv_error: osvError } : {}),
    checked_at: new Date().toISOString(),
  };
}


// ---------- tool: check_install_risk ----------
// Install-time execution risk: lifecycle script command patterns (npm),
// publisher/provenance/dormancy signals, and sdist-only source builds (PyPI).
// Metadata only — tarballs/sdists are never downloaded or executed.
function scriptFinding(id, severity, title, evidence, recommendation) {
  return { id, severity, title, evidence: String(evidence || "").slice(0, 160), recommendation };
}
function analyzeScriptPatterns(scriptName, command) {
  const cmd = String(command || "");
  const out = [];
  const add = (id, severity, title, recommendation) =>
    out.push(scriptFinding(id, severity, title, `${scriptName}: ${cmd}`, recommendation));
  if (/\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh)\b/i.test(cmd) ||
      /\b(sh|bash|zsh)\s+-c\s+["']?\$\(\s*(curl|wget)\b/i.test(cmd))
    add("remote_pipe_shell", "critical", "Install script pipes remote code into a shell",
      "Do not install; this downloads and executes arbitrary remote code at install time.");
  else if (/\b(curl|wget|Invoke-WebRequest|Invoke-Expression|iwr|iex)\b/i.test(cmd) && /https?:\/\//i.test(cmd))
    add("remote_download", "high", "Install script downloads from the network",
      "Inspect what is downloaded and why before installing.");
  if (/\beval\s*\(|\bnode\s+(--eval|-e)\b|\bpython[0-9.]*\s+-c\b|powershell(\.exe)?\s+[^&|;]*-(enc|EncodedCommand)\b/i.test(cmd))
    add("dynamic_eval", "high", "Install script evaluates code dynamically",
      "Inspect the evaluated code before installing.");
  if (/base64\s+(-d|--decode)\b|\batob\s*\(|Buffer\.from\([^)]*['"]base64['"]\)/i.test(cmd) ||
      /[A-Za-z0-9+/]{80,}={0,2}/.test(cmd))
    add("base64_payload", "high", "Install script contains an encoded payload",
      "Decode and inspect the payload before installing.");
  if (/\.ssh\b|id_rsa|\.npmrc\b|\.aws\b|process\.env\.[A-Z_]*(TOKEN|SECRET|KEY|PASSWORD)|\$(HOME|USERPROFILE)[\\/]\.config/i.test(cmd))
    add("secret_access", "critical", "Install script references credentials or secret files",
      "Do not install; install scripts have no legitimate need for your credentials.");
  if (/https?:\/\/[^\s"']+/i.test(cmd) && !out.some((f) => f.id === "remote_download" || f.id === "remote_pipe_shell"))
    add("network_endpoint", "medium", "Install script references a network endpoint",
      "Check why installation needs network access.");
  if (/chmod\s+\+x|\.(exe|dll|so|dylib)\b/i.test(cmd))
    add("binary_exec", "medium", "Install script executes or marks a binary executable",
      "Verify the binary's origin and signature before installing.");
  return out;
}
function installRiskResult(base, findings, signals, notTested) {
  const seen = new Set();
  const deduped = findings.filter((f) => {
    const k = `${f.id}\n${f.evidence}`;
    if (seen.has(k)) return false;
    seen.add(k); return true;
  });
  const weights = { critical: 45, high: 25, medium: 10, low: 3 };
  const risk = Math.min(100, deduped.reduce((s, f) => s + (weights[f.severity] || 0), 0));
  const decision = deduped.some((f) => f.severity === "critical") || risk >= 70 ? "BLOCK"
    : risk >= 20 || deduped.some((f) => f.severity === "high") ? "CAUTION" : "SAFE";
  const recommendation = decision === "BLOCK"
    ? "Do not install this version; a critical install-time risk signal was found."
    : decision === "CAUTION"
      ? "Review the findings before installing; consider pinning a previous version or using --ignore-scripts."
      : "No install-time risk signals found in registry metadata.";
  return { ...base, risk_score: risk, decision, findings: deduped, signals,
    recommendation, not_tested: notTested, checked_at: new Date().toISOString() };
}
async function checkInstallRisk(input) {
  const { ecosystem, name, version } = input;
  if (ecosystem === "npm") {
    const notTested = [
      "tarball file contents are not downloaded or inspected",
      "install script file contents (e.g. install.js) are not inspected, only command strings in registry metadata",
    ];
    const { status, data } = await fetchJson(`https://registry.npmjs.org/${encodeURIComponent(name)}`);
    if (status === 404 || !data)
      return installRiskResult({ ecosystem, name, version, exists: false, version_exists: false },
        [scriptFinding("package_not_found", "critical", "Package does not exist on npm", name,
          "Do not install; check for a hallucinated or typosquatted name.")], {}, notTested);
    const target = version || data["dist-tags"]?.latest || null;
    const versionMeta = target ? data.versions?.[target] : null;
    if (!versionMeta)
      return installRiskResult({ ecosystem, name, version: target, exists: true, version_exists: false },
        [scriptFinding("version_not_found", "critical", "Requested version does not exist", `${name}@${target}`,
          "Do not install; verify the version string.")], {}, notTested);
    const findings = [];
    const scripts = versionMeta.scripts && typeof versionMeta.scripts === "object" ? versionMeta.scripts : {};
    const lifecycle = ["preinstall", "install", "postinstall"]
      .filter((s) => typeof scripts[s] === "string" && scripts[s].trim());
    if (lifecycle.length)
      findings.push(scriptFinding("install_script_present",
        lifecycle.includes("postinstall") ? "medium" : "low",
        `Package runs lifecycle scripts at install time (${lifecycle.join(", ")})`,
        lifecycle.map((s) => `${s}: ${scripts[s]}`).join("; "),
        "Legitimate for native builds, but review the commands; --ignore-scripts disables them."));
    for (const s of lifecycle) findings.push(...analyzeScriptPatterns(s, scripts[s]));
    const dist = versionMeta.dist || {};
    const provenance = !!dist.attestations;
    if (!provenance)
      findings.push(scriptFinding("no_provenance", "low", "No npm provenance attestation for this version",
        `${name}@${target}`, "Provenance is still uncommon; treat as a weak signal only."));
    if (dist.tarball) {
      let host = null;
      try { host = new URL(dist.tarball).hostname; } catch { /* malformed */ }
      if (host && host !== "registry.npmjs.org")
        findings.push(scriptFinding("external_tarball_host", "high", "Tarball is hosted outside the npm registry",
          dist.tarball, "Verify the external host is the project's own infrastructure."));
    }
    if (!dist.integrity)
      findings.push(scriptFinding("missing_integrity", "medium", "No integrity hash in registry metadata",
        `${name}@${target}`, "Without an integrity hash the tarball cannot be verified."));
    const publisher = versionMeta._npmUser?.name || null;
    const maintainers = Array.isArray(data.maintainers) ? data.maintainers.map((m) => m?.name).filter(Boolean) : [];
    const publisherIsMaintainer = publisher ? maintainers.includes(publisher) : null;
    if (publisher && publisherIsMaintainer === false)
      findings.push(scriptFinding("publisher_not_maintainer", "medium",
        "Version publisher is not in the current maintainer list", publisher,
        "Check whether maintainership changed hands recently."));
    // Previous published version, for publisher-change and dormancy signals.
    const times = data.time || {};
    const ordered = Object.keys(data.versions || {})
      .filter((v) => times[v] && !Number.isNaN(Date.parse(times[v])))
      .sort((a, b) => Date.parse(times[a]) - Date.parse(times[b]));
    const idx = ordered.indexOf(target);
    const previous = idx > 0 ? ordered[idx - 1] : null;
    const previousPublisher = previous ? data.versions[previous]?._npmUser?.name || null : null;
    if (publisher && previousPublisher && publisher !== previousPublisher)
      findings.push(scriptFinding("publisher_changed", "high",
        "Publisher changed since the previous version", `${previousPublisher} -> ${publisher}`,
        "Account takeover and maintainer handover look identical here; verify the change is legitimate."));
    let gapDays = null;
    if (previous && times[target] && times[previous])
      gapDays = Math.round((Date.parse(times[target]) - Date.parse(times[previous])) / 86400000);
    if (gapDays !== null && gapDays > 365 && ageDays(times[target]) !== null && ageDays(times[target]) < 90)
      findings.push(scriptFinding("dormant_revival", "high",
        `Package was dormant ${gapDays} days before this recent release`,
        `${previous} (${times[previous]}) -> ${target} (${times[target]})`,
        "Long-dormant packages suddenly releasing are a known takeover pattern; verify before upgrading."));
    return installRiskResult(
      { ecosystem, name, version: target, exists: true, version_exists: true },
      findings,
      { lifecycle_scripts: { preinstall: lifecycle.includes("preinstall"),
          install: lifecycle.includes("install"), postinstall: lifecycle.includes("postinstall") },
        provenance_attestation: provenance, publisher, publisher_is_maintainer: publisherIsMaintainer,
        previous_version: previous, previous_publisher: previousPublisher,
        target_published_at: times[target] || null,
        previous_published_at: previous ? times[previous] : null, gap_days: gapDays,
        tarball_host: dist.tarball ? (() => { try { return new URL(dist.tarball).hostname; } catch { return null; } })() : null,
        file_count: dist.fileCount ?? null, unpacked_size: dist.unpackedSize ?? null },
      notTested);
  }
  // PyPI
  const notTested = [
    "setup.py / build-backend code inside the sdist is not downloaded or inspected",
    "PyPI attestations (PEP 740) are not checked by this endpoint",
  ];
  const { status, data } = await fetchJson(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`);
  if (status === 404 || !data?.info)
    return installRiskResult({ ecosystem, name, version, exists: false, version_exists: false },
      [scriptFinding("package_not_found", "critical", "Package does not exist on PyPI", name,
        "Do not install; check for a hallucinated or typosquatted name.")], {}, notTested);
  const target = version || data.info.version || null;
  const files = (target === data.info.version && Array.isArray(data.urls) && data.urls.length)
    ? data.urls : (data.releases?.[target] || []);
  if (!files.length)
    return installRiskResult({ ecosystem, name, version: target, exists: true, version_exists: false },
      [scriptFinding("version_not_found", "critical", "Requested version has no release files", `${name}==${target}`,
        "Do not install; verify the version string.")], {}, notTested);
  const findings = [];
  const hasWheel = files.some((f) => f.packagetype === "bdist_wheel");
  const hasSdist = files.some((f) => f.packagetype === "sdist");
  const allYanked = files.every((f) => f.yanked);
  if (hasSdist && !hasWheel)
    findings.push(scriptFinding("sdist_only_install_executes_code", "medium",
      "Only an sdist is published; pip will build from source and run build code",
      files.map((f) => f.filename).filter(Boolean).join(", "),
      "Prefer a version with a wheel, or inspect the sdist build code first."));
  if (allYanked)
    findings.push(scriptFinding("all_files_yanked", "high", "All files for this version are yanked",
      `${name}==${target}`, "Yanked releases were withdrawn by the maintainer; do not install."));
  const uploadOf = (fs) => (fs || []).map((f) => f.upload_time_iso_8601 || f.upload_time)
    .filter(Boolean).sort()[0] || null;
  const releases = Object.entries(data.releases || {})
    .map(([v, fs]) => ({ v, t: uploadOf(fs) })).filter((r) => r.t)
    .sort((a, b) => Date.parse(a.t) - Date.parse(b.t));
  const rIdx = releases.findIndex((r) => r.v === target);
  const previous = rIdx > 0 ? releases[rIdx - 1] : null;
  const targetUploaded = uploadOf(files) || (rIdx >= 0 ? releases[rIdx].t : null);
  let gapDays = null;
  if (previous && targetUploaded)
    gapDays = Math.round((Date.parse(targetUploaded) - Date.parse(previous.t)) / 86400000);
  if (gapDays !== null && gapDays > 365 && ageDays(targetUploaded) !== null && ageDays(targetUploaded) < 90)
    findings.push(scriptFinding("dormant_revival", "high",
      `Package was dormant ${gapDays} days before this recent release`,
      `${previous.v} (${previous.t}) -> ${target} (${targetUploaded})`,
      "Long-dormant packages suddenly releasing are a known takeover pattern; verify before upgrading."));
  return installRiskResult(
    { ecosystem, name, version: target, exists: true, version_exists: true },
    findings,
    { has_wheel: hasWheel, has_sdist: hasSdist, file_count: files.length,
      total_size_bytes: files.reduce((s, f) => s + (typeof f.size === "number" ? f.size : 0), 0),
      all_yanked: allYanked, requires_python: data.info.requires_python || null,
      provenance_attestation: null, previous_version: previous?.v || null,
      target_published_at: targetUploaded, previous_published_at: previous?.t || null, gap_days: gapDays },
    notTested);
}

export { checkPackageTrust, detectSlopsquatting, auditManifest, checkInstallRisk, validateToolInput };
