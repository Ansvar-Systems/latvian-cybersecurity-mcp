/**
 * CERT.LV ingestion crawler — scrapes cert.lv for cybersecurity guidance,
 * advisories, and threat reports, then writes them into the SQLite database.
 *
 * Sources crawled:
 *   1. /lv/incidenti/bridinajumi       — vulnerability warnings (→ advisories table)
 *   2. /lv/zinas/iestadem              — institutional guidance (→ guidance table)
 *   3. /lv/zinas/ieteikumi-lietotajiem — user recommendations (→ guidance table)
 *   4. /lv/zinas/kiberlaikapstakli     — monthly cyber weather reports (→ guidance table)
 *   5. /lv/incidenti/riki-un-ieteikumi — tools & recommendations (→ guidance table)
 *   6. /lv/zinas/aktualitates          — news, filtered for security content (→ advisories table)
 *
 * Usage:
 *   npx tsx scripts/ingest-cert-lv.ts [--resume] [--dry-run] [--force]
 *
 * Flags:
 *   --resume   Skip items already present in the database (by reference)
 *   --dry-run  Log what would be inserted without touching the database
 *   --force    Drop and recreate all tables before ingestion
 *
 * Environment:
 *   CERT_LV_DB_PATH  — SQLite database path (default: data/cert-lv.db)
 */

import Database from "better-sqlite3";
import * as cheerio from "cheerio";
import { existsSync, mkdirSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import { SCHEMA_SQL } from "../src/db.js";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

const BASE_URL = "https://cert.lv";
const RATE_LIMIT_MS = 1500;
const MAX_RETRIES = 3;
const RETRY_BACKOFF_MS = 2000;
const REQUEST_TIMEOUT_MS = 30_000;

const DB_PATH = process.env["CERT_LV_DB_PATH"] ?? "data/cert-lv.db";

const FLAGS = {
  resume: process.argv.includes("--resume"),
  dryRun: process.argv.includes("--dry-run"),
  force: process.argv.includes("--force"),
};

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface ListEntry {
  url: string;
  title: string;
  date: string | null;
  category: string | null;
}

interface GuidanceRecord {
  reference: string;
  title: string;
  title_en: string | null;
  date: string | null;
  type: string;
  series: string;
  summary: string | null;
  full_text: string;
  topics: string | null;
  status: string;
}

interface AdvisoryRecord {
  reference: string;
  title: string;
  date: string | null;
  severity: string | null;
  affected_products: string | null;
  summary: string | null;
  full_text: string;
  cve_references: string | null;
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

async function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function fetchWithRetry(url: string, attempt = 1): Promise<string> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const res = await fetch(url, {
      headers: {
        "User-Agent":
          "AnsvarCERTLVCrawler/1.0 (+https://ansvar.eu; contact: hello@ansvar.ai)",
        Accept: "text/html,application/xhtml+xml",
        "Accept-Language": "lv,en;q=0.5",
      },
      signal: controller.signal,
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status} for ${url}`);
    }
    return await res.text();
  } catch (err) {
    if (attempt >= MAX_RETRIES) {
      throw new Error(
        `Failed after ${MAX_RETRIES} attempts: ${url} — ${(err as Error).message}`,
      );
    }
    const delay = RETRY_BACKOFF_MS * attempt;
    console.warn(
      `  [retry ${attempt}/${MAX_RETRIES}] ${url} — ${(err as Error).message}, waiting ${delay}ms`,
    );
    await sleep(delay);
    return fetchWithRetry(url, attempt + 1);
  } finally {
    clearTimeout(timeout);
  }
}

// ---------------------------------------------------------------------------
// Date parsing — Latvian months
// ---------------------------------------------------------------------------

const LV_MONTHS: Record<string, string> = {
  janvāris: "01",
  janvārī: "01",
  janvāri: "01",
  janvara: "01",
  februāris: "02",
  februārī: "02",
  februāri: "02",
  februāra: "02",
  marts: "03",
  martā: "03",
  marta: "03",
  aprīlis: "04",
  aprīlī: "04",
  aprīli: "04",
  aprīļa: "04",
  maijs: "05",
  maijā: "05",
  maija: "05",
  jūnijs: "06",
  jūnijā: "06",
  jūnija: "06",
  jūlijs: "07",
  jūlijā: "07",
  jūlija: "07",
  augusts: "08",
  augustā: "08",
  augusta: "08",
  septembris: "09",
  septembrī: "09",
  septembra: "09",
  oktobris: "10",
  oktobrī: "10",
  oktobra: "10",
  novembris: "11",
  novembrī: "11",
  novembra: "11",
  decembris: "12",
  decembrī: "12",
  decembra: "12",
};

/**
 * Parse Latvian date strings into ISO format (YYYY-MM-DD).
 * Handles:
 *   "2024. gada 15. marts"     → "2024-03-15"
 *   "15.03.2024"               → "2024-03-15"
 *   "2024-03-15"               → pass-through
 *   "15. janvāris 2024"        → "2024-01-15"
 */
function parseLatvianDate(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const s = raw.trim();

  // ISO format pass-through
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return s;

  // DD.MM.YYYY numeric
  const numMatch = s.match(/^(\d{1,2})\.(\d{1,2})\.(\d{4})$/);
  if (numMatch) {
    const [, d, m, y] = numMatch;
    return `${y}-${m!.padStart(2, "0")}-${d!.padStart(2, "0")}`;
  }

  // "YYYY. gada DD. monthname" (common Latvian formal format)
  const gadaMatch = s.match(
    /(\d{4})\.\s*gada\s+(\d{1,2})\.\s*(\S+)/i,
  );
  if (gadaMatch) {
    const [, y, d, monthWord] = gadaMatch;
    const m = LV_MONTHS[monthWord!.toLowerCase()];
    if (m) {
      return `${y}-${m}-${d!.padStart(2, "0")}`;
    }
  }

  // "DD. monthname YYYY"
  const wordMatch = s.match(/^(\d{1,2})\.\s*(\S+)\s+(\d{4})$/);
  if (wordMatch) {
    const [, d, monthWord, y] = wordMatch;
    const m = LV_MONTHS[monthWord!.toLowerCase()];
    if (m) {
      return `${y}-${m}-${d!.padStart(2, "0")}`;
    }
  }

  return null;
}

/**
 * Extract an ISO date from a CERT.LV article URL.
 * URLs follow pattern /lv/YYYY/MM/slug → YYYY-MM-01 (day unknown from URL alone).
 */
function dateFromUrl(url: string): string | null {
  const match = url.match(/\/lv\/(\d{4})\/(\d{2})\//);
  if (!match) return null;
  return `${match[1]}-${match[2]}-01`;
}

// ---------------------------------------------------------------------------
// Reference ID generation
// ---------------------------------------------------------------------------

/**
 * Build a stable reference from a CERT.LV URL.
 * /lv/2024/01/gitlab-kritiskas-ievainojamibas → CERT-LV-BRD-2024-01-gitlab-kritiskas-ievainojamibas
 */
function makeReference(url: string, prefix: string): string {
  const match = url.match(/\/lv\/(\d{4})\/(\d{2})\/(.+?)\/?$/);
  if (match) {
    const [, year, month, slug] = match;
    // Truncate slug to keep references manageable
    const shortSlug = slug!.slice(0, 60).replace(/-+$/, "");
    return `${prefix}-${year}-${month}-${shortSlug}`;
  }
  // Fallback: hash from URL path
  const path = new URL(url).pathname
    .replace(/^\/lv\//, "")
    .replace(/\//g, "-")
    .slice(0, 80);
  return `${prefix}-${path}`;
}

// ---------------------------------------------------------------------------
// List-page scraping
// ---------------------------------------------------------------------------

/**
 * Scrape a CERT.LV paginated list page (brīdinājumi, aktualitātes, ieteikumi, etc.).
 * CERT.LV uses ?p=N pagination. Each entry has an h2 or h3 heading with a link,
 * followed by date and category metadata.
 */
async function scrapeListPages(
  baseListUrl: string,
  maxPages: number = 20,
): Promise<ListEntry[]> {
  const allEntries: ListEntry[] = [];
  const seenUrls = new Set<string>();

  for (let page = 1; page <= maxPages; page++) {
    const listUrl = page === 1 ? baseListUrl : `${baseListUrl}?p=${page}`;
    console.log(`  Fetching list page ${page}: ${listUrl}`);

    let html: string;
    try {
      html = await fetchWithRetry(listUrl);
    } catch (err) {
      console.warn(
        `  [warn] Could not fetch page ${page}: ${(err as Error).message}`,
      );
      break;
    }

    const $ = cheerio.load(html);
    const pageEntries: ListEntry[] = [];

    // Find the main content area
    const contentArea =
      $("main").length > 0
        ? $("main")
        : $("#content").length > 0
          ? $("#content")
          : $(".content").length > 0
            ? $(".content")
            : $("body");

    // CERT.LV list pages use h2/h3 headings with anchor links for entries
    contentArea.find("h2 a, h3 a").each((_i, el) => {
      const $a = $(el);
      const href = $a.attr("href");
      if (!href) return;

      // Only follow internal article links matching /lv/YYYY/MM/slug pattern
      const isInternal =
        href.startsWith("/lv/") || href.startsWith(`${BASE_URL}/lv/`);
      if (!isInternal) return;
      if (!href.match(/\/\d{4}\/\d{2}\//)) return;

      const title = $a.text().trim();
      if (!title || title.length < 5) return;

      const fullUrl = href.startsWith("/") ? `${BASE_URL}${href}` : href;
      if (seenUrls.has(fullUrl)) return;
      seenUrls.add(fullUrl);

      // Try to extract date from surrounding text
      const $heading = $a.closest("h2, h3");
      let dateStr: string | null = null;

      // Look in sibling/parent elements for date pattern [YYYY-MM-DD]
      const surroundingText = $heading.parent().text();
      const isoMatch = surroundingText.match(/(\d{4}-\d{2}-\d{2})/);
      if (isoMatch) {
        dateStr = isoMatch[1]!;
      }

      // Look for DD.MM.YYYY pattern
      if (!dateStr) {
        const numDateMatch = surroundingText.match(
          /(\d{1,2})\.(\d{1,2})\.(\d{4})/,
        );
        if (numDateMatch) {
          dateStr = parseLatvianDate(numDateMatch[0]!);
        }
      }

      // Fall back to URL-derived date
      if (!dateStr) {
        dateStr = dateFromUrl(fullUrl);
      }

      // Extract category from nearby category tag links
      let category: string | null = null;
      const $parent = $heading.parent();
      $parent.find("a").each((_j, catEl) => {
        const catHref = $(catEl).attr("href") ?? "";
        const catText = $(catEl).text().trim();
        if (
          catHref.includes("/zinas/") &&
          !catHref.match(/\/\d{4}\//) &&
          catText.length > 2 &&
          catText.length < 40
        ) {
          category = catText;
        }
      });

      pageEntries.push({ url: fullUrl, title, date: dateStr, category });
    });

    if (pageEntries.length === 0) {
      // No entries found — we are past the last page
      console.log(`  No entries on page ${page}, stopping pagination`);
      break;
    }

    allEntries.push(...pageEntries);

    // Check if there is a next page link
    const hasNextPage =
      $('a[href*="?p="]').filter((_i, el) => {
        const text = $(el).text().trim();
        return text === "›" || text === "»" || text === "Nākamā";
      }).length > 0 ||
      $(`a[href*="?p=${page + 1}"]`).length > 0;

    if (!hasNextPage) {
      console.log(`  No next page link after page ${page}, stopping`);
      break;
    }

    await sleep(RATE_LIMIT_MS);
  }

  console.log(`  Total entries collected: ${allEntries.length}`);
  return allEntries;
}

// ---------------------------------------------------------------------------
// Detail-page scraping
// ---------------------------------------------------------------------------

/**
 * Scrape an individual article page and extract the body content.
 */
async function scrapeDetailPage(
  url: string,
): Promise<{ body: string; date: string | null; summary: string | null }> {
  const html = await fetchWithRetry(url);
  const $ = cheerio.load(html);

  // Remove navigation, header, footer, sidebars, scripts
  $(
    "nav, header, footer, .sidebar, .nav, .menu, .breadcrumb, script, style, noscript",
  ).remove();

  // Find the main content area
  const contentArea =
    $("article").length > 0
      ? $("article")
      : $("main").length > 0
        ? $("main")
        : $("#content").length > 0
          ? $("#content")
          : $(".content").length > 0
            ? $(".content")
            : $("body");

  // Extract date from the page text
  let date: string | null = null;
  const pageText = contentArea.text();

  // Try ISO date first
  const isoMatch = pageText.match(/(\d{4}-\d{2}-\d{2})/);
  if (isoMatch) {
    date = isoMatch[1]!;
  }

  // Try DD.MM.YYYY
  if (!date) {
    const numMatch = pageText.match(/(\d{1,2}\.\d{1,2}\.\d{4})/);
    if (numMatch) {
      date = parseLatvianDate(numMatch[1]!);
    }
  }

  // Try Latvian word dates: "YYYY. gada DD. monthname"
  if (!date) {
    const lvMatch = pageText.match(
      /(\d{4})\.\s*gada\s+(\d{1,2})\.\s*(\S+)/i,
    );
    if (lvMatch) {
      date = parseLatvianDate(lvMatch[0]!);
    }
  }

  // Fall back to URL-derived date
  if (!date) {
    date = dateFromUrl(url);
  }

  // Get the body text — structured from semantic elements
  const paragraphs: string[] = [];
  contentArea.find("h1, h2, h3, h4, p, li, blockquote, td, pre").each((_i, el) => {
    const text = $(el).text().trim();
    if (!text || text.length < 3) return;
    paragraphs.push(text);
  });

  const body = paragraphs.join("\n\n");

  // First substantial paragraph as summary (skip very short fragments)
  let summary: string | null = null;
  for (const p of paragraphs) {
    if (p.length > 40 && !p.match(/^\d{4}-/) && !p.match(/^CERT\.LV$/i)) {
      summary = p.length > 500 ? p.slice(0, 497) + "..." : p;
      break;
    }
  }

  return { body, date, summary };
}

// ---------------------------------------------------------------------------
// Tools & recommendations page scraping (non-paginated, inline links)
// ---------------------------------------------------------------------------

/**
 * Scrape /lv/incidenti/riki-un-ieteikumi — this page lists tools and
 * recommendations inline with numbered entries linking to sub-pages or PDFs.
 */
async function scrapeToolsAndRecommendations(
  pageUrl: string,
): Promise<GuidanceRecord[]> {
  console.log(`\n  Fetching tools & recommendations: ${pageUrl}`);
  const html = await fetchWithRetry(pageUrl);
  const $ = cheerio.load(html);
  const records: GuidanceRecord[] = [];

  // Remove navigation
  $("nav, header, footer, script, style, noscript").remove();

  const contentArea =
    $("main").length > 0
      ? $("main")
      : $("#content").length > 0
        ? $("#content")
        : $("body");

  // Find all links to articles or tools
  contentArea.find("a").each((_i, el) => {
    const $a = $(el);
    const href = $a.attr("href");
    if (!href) return;

    // Only include links to CERT.LV articles or GitHub repos
    const isArticle =
      (href.startsWith("/lv/") || href.startsWith(`${BASE_URL}/lv/`)) &&
      href.match(/\/\d{4}\/\d{2}\//);
    const isGithub = href.startsWith("https://github.com/cert-lv/");

    if (!isArticle && !isGithub) return;

    const title = $a.text().trim();
    if (!title || title.length < 5) return;

    const fullUrl = href.startsWith("/") ? `${BASE_URL}${href}` : href;

    // Extract surrounding description text
    const $parent = $a.parent();
    const parentText = $parent.text().trim();
    const description = parentText
      .replace(title, "")
      .replace(/^\s*[-–—:]\s*/, "")
      .trim();

    const reference = isGithub
      ? `CERT-LV-TOOL-${href.split("/").pop() ?? "unknown"}`
      : makeReference(fullUrl, "CERT-LV-RIK");

    const dateStr = isArticle ? dateFromUrl(fullUrl) : null;

    records.push({
      reference,
      title,
      title_en: null,
      date: dateStr,
      type: isGithub ? "tool" : "recommendation",
      series: "riki-un-ieteikumi",
      summary: description.length > 10 ? description.slice(0, 500) : null,
      full_text: [title, description].filter(Boolean).join("\n\n"),
      topics: extractTopics(`${title} ${description}`),
      status: "current",
    });
  });

  console.log(`  Extracted ${records.length} tool/recommendation entries`);
  return records;
}

// ---------------------------------------------------------------------------
// CVE extraction
// ---------------------------------------------------------------------------

function extractCVEs(text: string): string | null {
  const cves = text.match(/CVE-\d{4}-\d{4,}/g);
  if (!cves || cves.length === 0) return null;
  return JSON.stringify([...new Set(cves)]);
}

// ---------------------------------------------------------------------------
// Affected product extraction
// ---------------------------------------------------------------------------

/**
 * Attempt to extract affected product names from advisory text.
 * Looks for well-known vendor/product names mentioned in context.
 */
function extractAffectedProducts(title: string, body: string): string | null {
  const combined = `${title} ${body}`;
  const products: string[] = [];

  const productPatterns: Array<{ pattern: RegExp; name: string }> = [
    { pattern: /\bCisco\b/i, name: "Cisco" },
    { pattern: /\bFortinet\b|\bFortiOS\b|\bFortiProxy\b|\bFortiGate\b/i, name: "Fortinet" },
    { pattern: /\bZyxel\b/i, name: "Zyxel" },
    { pattern: /\bMicrosoft\b|\bWindows\b|\bOffice\b|\bExchange\b|\bSharePoint\b/i, name: "Microsoft" },
    { pattern: /\bVMware\b|\bESXi\b/i, name: "VMware" },
    { pattern: /\bApache\b/i, name: "Apache" },
    { pattern: /\bIvanti\b/i, name: "Ivanti" },
    { pattern: /\bCitrix\b/i, name: "Citrix" },
    { pattern: /\bJetBrains\b|\bTeamCity\b/i, name: "JetBrains" },
    { pattern: /\bGitLab\b/i, name: "GitLab" },
    { pattern: /\bOpenSSL\b/i, name: "OpenSSL" },
    { pattern: /\bChromium\b|\bChrome\b|\bGoogle Chrome\b/i, name: "Google Chrome/Chromium" },
    { pattern: /\bFirefox\b|\bMozilla\b/i, name: "Mozilla Firefox" },
    { pattern: /\bPalo Alto\b/i, name: "Palo Alto Networks" },
    { pattern: /\bSophos\b/i, name: "Sophos" },
    { pattern: /\bJuniper\b/i, name: "Juniper Networks" },
    { pattern: /\bQNAP\b/i, name: "QNAP" },
    { pattern: /\bSynology\b/i, name: "Synology" },
    { pattern: /\bUbuntu\b/i, name: "Ubuntu" },
    { pattern: /\bLinux\b/i, name: "Linux" },
    { pattern: /\bAndroid\b/i, name: "Android" },
    { pattern: /\bApple\b|\biOS\b|\bmacOS\b/i, name: "Apple" },
    { pattern: /\bSAP\b/i, name: "SAP" },
    { pattern: /\bOracle\b/i, name: "Oracle" },
    { pattern: /\bWordPress\b/i, name: "WordPress" },
    { pattern: /\bDrupal\b/i, name: "Drupal" },
    { pattern: /\bTP-Link\b/i, name: "TP-Link" },
    { pattern: /\bD-Link\b/i, name: "D-Link" },
    { pattern: /\bHikvision\b/i, name: "Hikvision" },
    { pattern: /\bVeeam\b/i, name: "Veeam" },
    { pattern: /\bSD-WAN\b/i, name: "SD-WAN" },
  ];

  for (const { pattern, name } of productPatterns) {
    if (pattern.test(combined)) {
      products.push(name);
    }
  }

  return products.length > 0 ? JSON.stringify(products) : null;
}

// ---------------------------------------------------------------------------
// Severity classification
// ---------------------------------------------------------------------------

/**
 * Classify severity from Latvian text.
 * CERT.LV uses terms like "kritiska" (critical), "augsta riska" (high risk),
 * "brīdinājums" (warning), "ievainojamība" (vulnerability).
 */
function classifySeverity(title: string, body: string): string {
  const combined = `${title} ${body}`.toLowerCase();

  if (
    combined.includes("kritisk") ||
    combined.includes("critical") ||
    combined.includes("nekavējoties") ||
    combined.includes("nulles dienas") ||
    combined.includes("zero-day") ||
    combined.includes("zero day") ||
    combined.includes("aktīva izmantošana") ||
    combined.includes("actively exploited")
  ) {
    return "critical";
  }
  if (
    combined.includes("augsta riska") ||
    combined.includes("high risk") ||
    combined.includes("ransomware") ||
    combined.includes("izspiedējvīrus") ||
    combined.includes("steidzam") ||
    combined.includes("bīstam") ||
    combined.includes("nopietn") ||
    combined.includes("būtisk")
  ) {
    return "high";
  }
  if (
    combined.includes("brīdinājums") ||
    combined.includes("brīdina") ||
    combined.includes("ievainojamīb") ||
    combined.includes("ievainojamib") ||
    combined.includes("phishing") ||
    combined.includes("pikšķerēšan") ||
    combined.includes("krāpniek") ||
    combined.includes("krāpšan") ||
    combined.includes("uzbrukum")
  ) {
    return "medium";
  }
  return "informational";
}

// ---------------------------------------------------------------------------
// Guidance type classification
// ---------------------------------------------------------------------------

function classifyGuidanceType(
  title: string,
  url: string,
  category: string | null,
): string {
  const combined = `${title} ${url} ${category ?? ""}`.toLowerCase();

  if (combined.includes("vadlīnij") || combined.includes("guideline")) {
    return "guideline";
  }
  if (combined.includes("ieteikum") || combined.includes("rekomendācij")) {
    return "recommendation";
  }
  if (combined.includes("kiberlaikapstākļi") || combined.includes("pārskats")) {
    return "report";
  }
  if (combined.includes("rīk") || combined.includes("tool")) {
    return "tool";
  }
  if (combined.includes("seminārs") || combined.includes("apmācīb")) {
    return "training";
  }
  if (combined.includes("likum") || combined.includes("normatīv")) {
    return "regulation";
  }
  if (combined.includes("analīz") || combined.includes("pētījum")) {
    return "analysis";
  }
  return "recommendation";
}

// ---------------------------------------------------------------------------
// Topic extraction
// ---------------------------------------------------------------------------

const TOPIC_KEYWORDS: Record<string, string[]> = {
  cloud: ["mākoņ", "cloud"],
  "ICS/OT": ["ics", "scada", "ot/it", "rūpniecisk", "industriāl"],
  ransomware: ["ransomware", "izspiedējvīrus", "izpirkšan"],
  phishing: ["phishing", "pikšķerēšan", "pikšķerēšan"],
  DDoS: ["ddos"],
  malware: ["ļaunatūr", "malware", "vīrus", "trojān"],
  vulnerability: ["ievainojamīb", "vulnerability", "CVE-"],
  NIS2: ["nis2", "nis 2"],
  MFA: ["mfa", "daudzfaktoru", "multifaktor", "divfaktoru", "2fa"],
  VPN: ["vpn", "virtuāl", "privāt", "tīkl"],
  email_security: ["e-past", "epast", "e-mail"],
  DNS: ["dns", "ugunsmūr"],
  encryption: ["šifrēšan", "kriptogr", "ssl", "tls"],
  password: ["parol", "password"],
  incident_response: ["incident", "reaģēšan", "atbildīg"],
  supply_chain: ["piegādes ķēd", "supply chain", "piegādātāj"],
  IoT: ["iot", "lietu internets"],
  AI: ["mākslīg", "intelekt", "ai ", "deepfake"],
  critical_infrastructure: ["kritisk", "infrastruktūr"],
  data_protection: ["datu aizsardz", "personas dat", "gdpr", "privātum"],
  backup: ["dublēšan", "rezerves kop", "backup"],
  network_security: ["tīkla drošīb", "bgp", "maršrutētāj", "firewall"],
  social_engineering: ["sociāl", "inženierij", "viltošan", "krāpšan"],
  geopolitics: ["ģeopolitisk", "Krievij", "Ķīn", "Baltkrievij"],
};

function extractTopics(text: string): string | null {
  const lower = text.toLowerCase();
  const found: string[] = [];
  for (const [topic, keywords] of Object.entries(TOPIC_KEYWORDS)) {
    if (keywords.some((kw) => lower.includes(kw))) {
      found.push(topic);
    }
  }
  return found.length > 0 ? JSON.stringify(found) : null;
}

// ---------------------------------------------------------------------------
// Database operations
// ---------------------------------------------------------------------------

function openDb(): Database.Database {
  const dir = dirname(DB_PATH);
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });

  if (FLAGS.force && existsSync(DB_PATH)) {
    unlinkSync(DB_PATH);
    console.log(`Deleted existing database: ${DB_PATH}`);
  }

  const db = new Database(DB_PATH);
  db.pragma("journal_mode = WAL");
  db.pragma("foreign_keys = ON");
  db.exec(SCHEMA_SQL);
  return db;
}

function guidanceExists(db: Database.Database, reference: string): boolean {
  const row = db
    .prepare("SELECT 1 FROM guidance WHERE reference = ?")
    .get(reference);
  return row !== undefined;
}

function advisoryExists(db: Database.Database, reference: string): boolean {
  const row = db
    .prepare("SELECT 1 FROM advisories WHERE reference = ?")
    .get(reference);
  return row !== undefined;
}

function insertGuidance(db: Database.Database, rec: GuidanceRecord): void {
  db.prepare(
    `INSERT OR REPLACE INTO guidance
       (reference, title, title_en, date, type, series, summary, full_text, topics, status)
     VALUES
       (@reference, @title, @title_en, @date, @type, @series, @summary, @full_text, @topics, @status)`,
  ).run(rec);
}

function insertAdvisory(db: Database.Database, rec: AdvisoryRecord): void {
  db.prepare(
    `INSERT OR REPLACE INTO advisories
       (reference, title, date, severity, affected_products, summary, full_text, cve_references)
     VALUES
       (@reference, @title, @date, @severity, @affected_products, @summary, @full_text, @cve_references)`,
  ).run(rec);
}

function upsertFramework(
  db: Database.Database,
  id: string,
  name: string,
  name_en: string | null,
  description: string | null,
  count: number,
): void {
  db.prepare(
    `INSERT INTO frameworks (id, name, name_en, description, document_count)
     VALUES (@id, @name, @name_en, @description, @document_count)
     ON CONFLICT(id) DO UPDATE SET document_count = @document_count`,
  ).run({ id, name, name_en, description, document_count: count });
}

// ---------------------------------------------------------------------------
// Crawl pipelines
// ---------------------------------------------------------------------------

/**
 * Crawl /lv/incidenti/bridinajumi — vulnerability warnings → advisories table.
 */
async function crawlBridinajumi(db: Database.Database): Promise<number> {
  console.log("\n=== Crawling: Brīdinājumi (Warnings / Advisories) ===");
  const entries = await scrapeListPages(
    `${BASE_URL}/lv/incidenti/bridinajumi`,
    10,
  );

  let count = 0;
  for (const entry of entries) {
    const reference = makeReference(entry.url, "CERT-LV-BRD");

    if (FLAGS.resume && advisoryExists(db, reference)) {
      console.log(`  [skip] ${reference} — ${entry.title}`);
      continue;
    }

    await sleep(RATE_LIMIT_MS);
    console.log(`  [fetch] ${entry.url}`);

    try {
      const detail = await scrapeDetailPage(entry.url);
      const fullText = detail.body || entry.title;
      const date = detail.date ?? entry.date;

      const rec: AdvisoryRecord = {
        reference,
        title: entry.title,
        date,
        severity: classifySeverity(entry.title, fullText),
        affected_products: extractAffectedProducts(entry.title, fullText),
        summary: detail.summary,
        full_text: fullText,
        cve_references: extractCVEs(fullText),
      };

      if (FLAGS.dryRun) {
        console.log(`  [dry-run] Would insert advisory: ${reference}`);
      } else {
        insertAdvisory(db, rec);
        console.log(`  [ok] ${reference} — ${entry.title}`);
      }
      count++;
    } catch (err) {
      console.error(
        `  [error] Failed to process ${entry.url}: ${(err as Error).message}`,
      );
    }
  }

  return count;
}

/**
 * Crawl /lv/zinas/aktualitates — news, filtered for security-relevant items
 * → advisories table.
 */
async function crawlAktualitates(db: Database.Database): Promise<number> {
  console.log("\n=== Crawling: Aktualitātes (News — security-relevant) ===");
  const entries = await scrapeListPages(
    `${BASE_URL}/lv/zinas/aktualitates`,
    10,
  );

  // Filter for security-relevant news
  const securityKeywords = [
    "ievainojamīb",
    "ievainojamib",
    "brīdinājum",
    "bridinajum",
    "uzbrukum",
    "incident",
    "draud",
    "ransomware",
    "phishing",
    "pikšķerēšan",
    "ddos",
    "ļaunatūr",
    "launatur",
    "krāpniek",
    "krapniek",
    "kiberdros",
    "drošīb",
    "drosib",
    "haker",
    "kompromitē",
    "vīrus",
    "malware",
    "exploit",
  ];

  const relevant = entries.filter((e) => {
    const lower = e.title.toLowerCase();
    return securityKeywords.some((kw) => lower.includes(kw));
  });

  console.log(
    `  Filtered ${relevant.length} security-relevant from ${entries.length} total news`,
  );

  let count = 0;
  for (const entry of relevant) {
    const reference = makeReference(entry.url, "CERT-LV-NEWS");

    if (FLAGS.resume && advisoryExists(db, reference)) {
      console.log(`  [skip] ${reference} — ${entry.title}`);
      continue;
    }

    await sleep(RATE_LIMIT_MS);
    console.log(`  [fetch] ${entry.url}`);

    try {
      const detail = await scrapeDetailPage(entry.url);
      const fullText = detail.body || entry.title;
      const date = detail.date ?? entry.date;

      const rec: AdvisoryRecord = {
        reference,
        title: entry.title,
        date,
        severity: classifySeverity(entry.title, fullText),
        affected_products: extractAffectedProducts(entry.title, fullText),
        summary: detail.summary,
        full_text: fullText,
        cve_references: extractCVEs(fullText),
      };

      if (FLAGS.dryRun) {
        console.log(`  [dry-run] Would insert advisory: ${reference}`);
      } else {
        insertAdvisory(db, rec);
        console.log(`  [ok] ${reference} — ${entry.title}`);
      }
      count++;
    } catch (err) {
      console.error(
        `  [error] Failed to process ${entry.url}: ${(err as Error).message}`,
      );
    }
  }

  return count;
}

/**
 * Crawl /lv/zinas/iestadem — institutional cybersecurity guidance
 * → guidance table.
 */
async function crawlIestadem(db: Database.Database): Promise<number> {
  console.log("\n=== Crawling: Iestādēm (Institutional Guidance) ===");
  const entries = await scrapeListPages(
    `${BASE_URL}/lv/zinas/iestadem`,
    10,
  );

  let count = 0;
  for (const entry of entries) {
    const reference = makeReference(entry.url, "CERT-LV-IEST");

    if (FLAGS.resume && guidanceExists(db, reference)) {
      console.log(`  [skip] ${reference} — ${entry.title}`);
      continue;
    }

    await sleep(RATE_LIMIT_MS);
    console.log(`  [fetch] ${entry.url}`);

    try {
      const detail = await scrapeDetailPage(entry.url);
      const fullText = detail.body || entry.title;
      const date = detail.date ?? entry.date;

      const rec: GuidanceRecord = {
        reference,
        title: entry.title,
        title_en: null,
        date,
        type: classifyGuidanceType(entry.title, entry.url, entry.category),
        series: "iestadem",
        summary: detail.summary,
        full_text: fullText,
        topics: extractTopics(`${entry.title} ${fullText}`),
        status: "current",
      };

      if (FLAGS.dryRun) {
        console.log(`  [dry-run] Would insert guidance: ${reference}`);
      } else {
        insertGuidance(db, rec);
        console.log(`  [ok] ${reference} — ${entry.title}`);
      }
      count++;
    } catch (err) {
      console.error(
        `  [error] Failed to process ${entry.url}: ${(err as Error).message}`,
      );
    }
  }

  return count;
}

/**
 * Crawl /lv/zinas/ieteikumi-lietotajiem — user recommendations
 * → guidance table.
 */
async function crawlIeteikumiLietotajiem(
  db: Database.Database,
): Promise<number> {
  console.log("\n=== Crawling: Ieteikumi lietotājiem (User Recommendations) ===");
  const entries = await scrapeListPages(
    `${BASE_URL}/lv/zinas/ieteikumi-lietotajiem`,
    5,
  );

  let count = 0;
  for (const entry of entries) {
    const reference = makeReference(entry.url, "CERT-LV-IET");

    if (FLAGS.resume && guidanceExists(db, reference)) {
      console.log(`  [skip] ${reference} — ${entry.title}`);
      continue;
    }

    await sleep(RATE_LIMIT_MS);
    console.log(`  [fetch] ${entry.url}`);

    try {
      const detail = await scrapeDetailPage(entry.url);
      const fullText = detail.body || entry.title;
      const date = detail.date ?? entry.date;

      const rec: GuidanceRecord = {
        reference,
        title: entry.title,
        title_en: null,
        date,
        type: "recommendation",
        series: "ieteikumi-lietotajiem",
        summary: detail.summary,
        full_text: fullText,
        topics: extractTopics(`${entry.title} ${fullText}`),
        status: "current",
      };

      if (FLAGS.dryRun) {
        console.log(`  [dry-run] Would insert guidance: ${reference}`);
      } else {
        insertGuidance(db, rec);
        console.log(`  [ok] ${reference} — ${entry.title}`);
      }
      count++;
    } catch (err) {
      console.error(
        `  [error] Failed to process ${entry.url}: ${(err as Error).message}`,
      );
    }
  }

  return count;
}

/**
 * Crawl /lv/zinas/kiberlaikapstakli — monthly cyber weather reports
 * → guidance table.
 */
async function crawlKiberlaikapstakli(
  db: Database.Database,
): Promise<number> {
  console.log("\n=== Crawling: Kiberlaikapstākļi (Cyber Weather Reports) ===");
  const entries = await scrapeListPages(
    `${BASE_URL}/lv/zinas/kiberlaikapstakli`,
    5,
  );

  let count = 0;
  for (const entry of entries) {
    const reference = makeReference(entry.url, "CERT-LV-KIB");

    if (FLAGS.resume && guidanceExists(db, reference)) {
      console.log(`  [skip] ${reference} — ${entry.title}`);
      continue;
    }

    await sleep(RATE_LIMIT_MS);
    console.log(`  [fetch] ${entry.url}`);

    try {
      const detail = await scrapeDetailPage(entry.url);
      const fullText = detail.body || entry.title;
      const date = detail.date ?? entry.date;

      const rec: GuidanceRecord = {
        reference,
        title: entry.title,
        title_en: null,
        date,
        type: "report",
        series: "kiberlaikapstakli",
        summary: detail.summary,
        full_text: fullText,
        topics: extractTopics(`${entry.title} ${fullText}`),
        status: "current",
      };

      if (FLAGS.dryRun) {
        console.log(`  [dry-run] Would insert guidance: ${reference}`);
      } else {
        insertGuidance(db, rec);
        console.log(`  [ok] ${reference} — ${entry.title}`);
      }
      count++;
    } catch (err) {
      console.error(
        `  [error] Failed to process ${entry.url}: ${(err as Error).message}`,
      );
    }
  }

  return count;
}

/**
 * Crawl /lv/incidenti/riki-un-ieteikumi — tools & recommendations
 * (non-paginated, inline links) → guidance table.
 */
async function crawlRikiUnIeteikumi(
  db: Database.Database,
): Promise<number> {
  console.log("\n=== Crawling: Rīki un ieteikumi (Tools & Recommendations) ===");
  const records = await scrapeToolsAndRecommendations(
    `${BASE_URL}/lv/incidenti/riki-un-ieteikumi`,
  );

  let count = 0;
  for (const rec of records) {
    if (FLAGS.resume && guidanceExists(db, rec.reference)) {
      console.log(`  [skip] ${rec.reference} — ${rec.title}`);
      continue;
    }

    if (FLAGS.dryRun) {
      console.log(`  [dry-run] Would insert guidance: ${rec.reference}`);
    } else {
      insertGuidance(db, rec);
      console.log(`  [ok] ${rec.reference} — ${rec.title}`);
    }
    count++;
  }

  return count;
}

// ---------------------------------------------------------------------------
// Framework sync
// ---------------------------------------------------------------------------

function syncFrameworks(db: Database.Database): void {
  if (FLAGS.dryRun) {
    console.log("\n  [dry-run] Would sync framework metadata");
    return;
  }

  // Count guidance records by series
  const seriesCounts = db
    .prepare(
      "SELECT series, COUNT(*) as cnt FROM guidance GROUP BY series",
    )
    .all() as Array<{ series: string; cnt: number }>;

  const countFor = (series: string): number =>
    seriesCounts.find((s) => s.series === series)?.cnt ?? 0;

  const advisoryCount = (
    db.prepare("SELECT COUNT(*) as cnt FROM advisories").get() as {
      cnt: number;
    }
  ).cnt;

  upsertFramework(
    db,
    "cert-lv-bridinajumi",
    "CERT.LV Brīdinājumi un drošības ieteikumi",
    "CERT.LV Warnings and Security Advisories",
    "CERT.LV publicētie brīdinājumi par ievainojamībām, draudiem un aktīviem kiberuzbrukumiem.",
    advisoryCount,
  );

  upsertFramework(
    db,
    "cert-lv-iestadem",
    "Vadlīnijas iestādēm un organizācijām",
    "Guidance for Institutions and Organizations",
    "Kiberdrošības vadlīnijas, ieteikumi un labākā prakse valsts iestādēm un kritiskās infrastruktūras operatoriem.",
    countFor("iestadem"),
  );

  upsertFramework(
    db,
    "cert-lv-ieteikumi",
    "Ieteikumi lietotājiem",
    "User Recommendations",
    "Kiberdrošības ieteikumi un drošas prakses ieteikumi galalietotājiem.",
    countFor("ieteikumi-lietotajiem"),
  );

  upsertFramework(
    db,
    "cert-lv-kiberlaikapstakli",
    "Kiberlaikapstākļi — ikmēneša draudu pārskati",
    "Cyber Weather — Monthly Threat Reports",
    "CERT.LV ikmēneša kiberdraudu un incidentu pārskati par situāciju Latvijas kibertelpā.",
    countFor("kiberlaikapstakli"),
  );

  upsertFramework(
    db,
    "cert-lv-riki",
    "Rīki un ieteikumi",
    "Tools and Recommendations",
    "CERT.LV tehniskie rīki, drošības rekomendācijas un tehniskās vadlīnijas IT drošības speciālistiem.",
    countFor("riki-un-ieteikumi"),
  );

  upsertFramework(
    db,
    "nkdl",
    "Nacionālās kiberdrošības likums (NKDL)",
    "National Cybersecurity Law (NIS2 Implementation)",
    "Latvijas Nacionālās kiberdrošības likums — NIS2 direktīvas ieviešana, minimālās kiberdrošības prasības (MK Nr. 397), incidentu ziņošanas pienākumi.",
    0,
  );

  console.log("\n  Frameworks synced");
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function main(): Promise<void> {
  console.log("CERT.LV Ingestion Crawler");
  console.log("=========================");
  console.log(`Database   : ${DB_PATH}`);
  console.log(
    `Flags      : ${FLAGS.resume ? "--resume " : ""}${FLAGS.dryRun ? "--dry-run " : ""}${FLAGS.force ? "--force " : ""}`.trimEnd(),
  );
  console.log(`Rate limit : ${RATE_LIMIT_MS}ms between requests`);
  console.log(`Source     : ${BASE_URL}`);

  const db = openDb();

  const startTime = Date.now();

  // Crawl all sections
  const bridinajumiCount = await crawlBridinajumi(db);
  const aktualitatesCount = await crawlAktualitates(db);
  const iestademCount = await crawlIestadem(db);
  const ieteikumiCount = await crawlIeteikumiLietotajiem(db);
  const kiberlaikapstakliCount = await crawlKiberlaikapstakli(db);
  const rikiCount = await crawlRikiUnIeteikumi(db);

  // Sync frameworks
  syncFrameworks(db);

  // Final counts
  const elapsed = ((Date.now() - startTime) / 1000).toFixed(1);

  if (!FLAGS.dryRun) {
    const guidanceTotal = (
      db.prepare("SELECT COUNT(*) as cnt FROM guidance").get() as {
        cnt: number;
      }
    ).cnt;
    const advisoryTotal = (
      db.prepare("SELECT COUNT(*) as cnt FROM advisories").get() as {
        cnt: number;
      }
    ).cnt;
    const frameworkTotal = (
      db.prepare("SELECT COUNT(*) as cnt FROM frameworks").get() as {
        cnt: number;
      }
    ).cnt;

    console.log("\n=========================");
    console.log("Ingestion complete");
    console.log(
      `  Advisories (brīdinājumi) : ${bridinajumiCount} this run`,
    );
    console.log(
      `  Advisories (aktualitātes): ${aktualitatesCount} this run`,
    );
    console.log(
      `  Guidance (iestādēm)      : ${iestademCount} this run`,
    );
    console.log(
      `  Guidance (ieteikumi)     : ${ieteikumiCount} this run`,
    );
    console.log(
      `  Guidance (kiberlaikap.)  : ${kiberlaikapstakliCount} this run`,
    );
    console.log(
      `  Guidance (rīki)          : ${rikiCount} this run`,
    );
    console.log(`  ---`);
    console.log(`  Total guidance   : ${guidanceTotal}`);
    console.log(`  Total advisories : ${advisoryTotal}`);
    console.log(`  Total frameworks : ${frameworkTotal}`);
    console.log(`  Duration         : ${elapsed}s`);
  } else {
    const totalGuidance = iestademCount + ieteikumiCount + kiberlaikapstakliCount + rikiCount;
    const totalAdvisories = bridinajumiCount + aktualitatesCount;

    console.log("\n=========================");
    console.log("Dry-run complete (no data written)");
    console.log(`  Advisory candidates  : ${totalAdvisories}`);
    console.log(`  Guidance candidates  : ${totalGuidance}`);
    console.log(`  Duration             : ${elapsed}s`);
  }

  db.close();
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exit(1);
});
