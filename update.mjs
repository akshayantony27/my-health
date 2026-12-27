// Runs inside GitHub Actions. Gets WHOOP data, encrypts it, writes data.enc.
// You do not need to change anything here. Secrets come from GitHub Secrets.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { webcrypto as wc } from "node:crypto";
import { pathToFileURL } from "node:url";

const AUTH = "https://api.prod.whoop.com/oauth/oauth2/token";
const API = "https://api.prod.whoop.com/developer";
const DAYS = 120, ITER = 600000;
const env = (k) => (process.env[k] || "").trim();

async function key(pass, salt, use) {
  const k = await wc.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
  return wc.subtle.deriveKey({ name: "PBKDF2", salt, iterations: ITER, hash: "SHA-256" }, k, { name: "AES-GCM", length: 256 }, false, [use]);
}
// File layout: 16 bytes salt + 12 bytes iv + ciphertext, as base64
export async function encrypt(buf, pass) {
  const salt = wc.getRandomValues(new Uint8Array(16)), iv = wc.getRandomValues(new Uint8Array(12));
  const c = await wc.subtle.encrypt({ name: "AES-GCM", iv }, await key(pass, salt, "encrypt"), buf);
  return Buffer.concat([salt, iv, Buffer.from(c)]).toString("base64");
}
export async function decrypt(b64, pass) {
  const b = Buffer.from(b64, "base64");
  return Buffer.from(await wc.subtle.decrypt({ name: "AES-GCM", iv: b.subarray(16, 28) }, await key(pass, b.subarray(0, 16), "decrypt"), b.subarray(28)));
}

function siteUrl() {
  const [owner, repo] = env("GITHUB_REPOSITORY").split("/");
  const host = owner.toLowerCase() + ".github.io";
  return repo.toLowerCase() === host ? `https://${host}/` : `https://${host}/${repo}/`;
}

async function getToken(id, secret) {
  let code = env("CONNECT_CODE");
  if (code.startsWith("http")) code = new URL(code).searchParams.get("code") || "";
  const body = { client_id: id, client_secret: secret };
  if (code) Object.assign(body, { grant_type: "authorization_code", code, redirect_uri: siteUrl() });
  else {
    if (!existsSync("token.enc")) throw new Error("NOT CONNECTED YET: open your website, press Connect WHOOP, then run this again with the code.");
    let old;
    try { old = (await decrypt(readFileSync("token.enc", "utf8"), secret)).toString(); }
    catch { throw new Error("Could not open token.enc. If you changed WHOOP_CLIENT_SECRET, connect WHOOP again."); }
    Object.assign(body, { grant_type: "refresh_token", refresh_token: old, scope: "offline" });
  }
  const r = await fetch(AUTH, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(body) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`WHOOP login failed (${r.status} ${j.error || ""}). ${j.error_hint || j.error_description || ""} Connect WHOOP again from the website to get a new code.`);
  if (!j.refresh_token) throw new Error("WHOOP gave no refresh token. The 'offline' permission is missing.");
  // The old token is dead now, so save the new one before anything else.
  writeFileSync("token.enc", await encrypt(Buffer.from(j.refresh_token), secret));
  return j.access_token;
}

async function all(path, token) {
  const out = []; let next = "";
  const start = new Date(Date.now() - DAYS * 864e5).toISOString();
  for (let page = 0; page < 40; page++) {
    const q = new URLSearchParams({ limit: "25", start }); if (next) q.set("nextToken", next);
    let r;
    for (let t = 0; t < 4; t++) {
      r = await fetch(`${API}${path}?${q}`, { headers: { Authorization: `Bearer ${token}` } });
      if (r.status !== 429 && r.status < 500) break;
      await new Promise((s) => setTimeout(s, 5000 * (t + 1)));
    }
    if (!r.ok) throw new Error(`WHOOP data error ${r.status} at ${path}`);
    const j = await r.json(); out.push(...(j.records || [])); next = j.next_token;
    if (!next) break;
  }
  return out;
}

const r1 = (x, d = 1) => (typeof x === "number" ? +x.toFixed(d) : null);
const hrs = (ms) => (typeof ms === "number" ? +(ms / 36e5).toFixed(2) : null);
function local(iso, off) {
  const m = /^([+-])(\d\d):?(\d\d)$/.exec(off || ""), s = m ? (m[1] === "-" ? -1 : 1) * (m[2] * 60 + +m[3]) : 0;
  return new Date(Date.parse(iso) + s * 6e4);
}
const ymd = (d) => d.toISOString().slice(0, 10);

export function build(cycles, recs, sleeps, workouts) {
  const recBy = new Map(recs.map((r) => [r.cycle_id, r])), slBy = new Map();
  const asleep = (s) => { const g = s.score?.stage_summary; return g ? g.total_light_sleep_time_milli + g.total_slow_wave_sleep_time_milli + g.total_rem_sleep_time_milli : 0; };
  for (const s of sleeps) if (!s.nap && (!slBy.has(s.cycle_id) || asleep(s) > asleep(slBy.get(s.cycle_id)))) slBy.set(s.cycle_id, s);
  const days = new Map();
  for (const c of [...cycles].sort((a, b) => a.start.localeCompare(b.start))) {
    const s = slBy.get(c.id), r = recBy.get(c.id)?.score, g = s?.score?.stage_summary, n = s?.score?.sleep_needed;
    let d;
    if (s) d = ymd(local(s.end, s.timezone_offset));
    else { const t = local(c.start, c.timezone_offset); if (t.getUTCHours() >= 12) t.setUTCDate(t.getUTCDate() + 1); d = ymd(t); }
    const w = s && local(s.end, s.timezone_offset);
    days.set(d, {
      d, rec: r1(r?.recovery_score, 0), hrv: r1(r?.hrv_rmssd_milli), rhr: r1(r?.resting_heart_rate, 0), spo2: r1(r?.spo2_percentage), temp: r1(r?.skin_temp_celsius),
      strain: r1(c.score?.strain), steps: c.step_count ?? null,
      sleep: g ? hrs(asleep(s)) : null, light: hrs(g?.total_light_sleep_time_milli), deep: hrs(g?.total_slow_wave_sleep_time_milli), rem: hrs(g?.total_rem_sleep_time_milli), awake: hrs(g?.total_awake_time_milli),
      need: n ? hrs(n.baseline_milli + n.need_from_sleep_debt_milli + n.need_from_recent_strain_milli + n.need_from_recent_nap_milli) : null,
      perf: r1(s?.score?.sleep_performance_percentage, 0), cons: r1(s?.score?.sleep_consistency_percentage, 0), eff: r1(s?.score?.sleep_efficiency_percentage, 0), rr: r1(s?.score?.respiratory_rate),
      wake: w ? w.getUTCHours() * 60 + w.getUTCMinutes() : null, open: !c.end,
    });
  }
  const min = (ms) => (ms || 0) / 6e4;
  const wk = workouts.map((w) => { const z = w.score?.zone_durations || {}; return {
    d: ymd(local(w.start, w.timezone_offset)), sport: w.sport_name || "activity", min: Math.round((Date.parse(w.end) - Date.parse(w.start)) / 6e4),
    strain: r1(w.score?.strain), hr: w.score?.average_heart_rate ?? null,
    z13: Math.round(min(z.zone_one_milli) + min(z.zone_two_milli) + min(z.zone_three_milli)), z45: Math.round(min(z.zone_four_milli) + min(z.zone_five_milli)),
    strength: /weight|strength|powerlift|functional|crossfit/i.test(w.sport_name || ""),
  }; }).sort((a, b) => a.d.localeCompare(b.d));
  // Calories are left out on purpose: the values are not reliable.
  return { updated: new Date().toISOString(), days: [...days.values()].sort((a, b) => a.d.localeCompare(b.d)), workouts: wk };
}

async function main() {
  const id = env("WHOOP_CLIENT_ID"), secret = env("WHOOP_CLIENT_SECRET"), pass = env("SITE_PASSWORD");
  if (env("GITHUB_EVENT_NAME") === "schedule" && !(id && secret && pass && existsSync("token.enc"))) return console.log("Not set up yet.");
  for (const [k, v] of Object.entries({ WHOOP_CLIENT_ID: id, WHOOP_CLIENT_SECRET: secret, SITE_PASSWORD: pass })) if (!v) throw new Error(`Secret ${k} is missing. Add it in Settings > Secrets and variables > Actions.`);
  if (pass.length < 14) throw new Error("SITE_PASSWORD is too short. Use at least 14 characters, because the encrypted file is public.");
  const token = await getToken(id, secret);
  const [c, r, s, w] = [await all("/v2/cycle", token), await all("/v2/recovery", token), await all("/v2/activity/sleep", token), await all("/v2/activity/workout", token)];
  const data = build(c, r, s, w);
  writeFileSync("data.enc", await encrypt(gzipSync(JSON.stringify(data)), pass));
  console.log("Done. Data saved and encrypted."); // no health values in the public log
}
if (import.meta.url === pathToFileURL(process.argv[1]).href) main().catch((e) => { console.error("::error::" + e.message); process.exit(1); });
