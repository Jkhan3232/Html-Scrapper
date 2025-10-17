require("dotenv").config();
const express = require("express");
const bodyParser = require("body-parser");
const helmet = require("helmet");
const pLimit = require("p-limit").default;
const ipRangeCheck = require("ip-range-check");
const { chromium } = require("playwright");
const dns = require("dns").promises;
const { URL } = require("url");

const app = express();
app.use(helmet());
app.use(bodyParser.json({ limit: "2mb" }));

// CONFIG
const API_KEY = process.env.API_KEY || "changeme";
const PORT = process.env.PORT || 3300;
const MAX_CONCURRENCY = parseInt(process.env.MAX_CONCURRENCY || "5", 10);
const PAGE_TIMEOUT = parseInt(process.env.PAGE_TIMEOUT || "15000", 10);
const MAX_HTML_BYTES = parseInt(
  process.env.MAX_HTML_BYTES || 5 * 1024 * 1024,
  10
);

// 🔒 API Key middleware
app.use((req, res, next) => {
  const key = req.headers["x-api-key"] || req.query.api_key;
  if (!key || key !== API_KEY)
    return res.status(401).json({ error: "unauthorized" });
  next();
});

// 🛡️ SSRF Protection
async function isUrlAllowed(rawUrl) {
  try {
    const url = new URL(rawUrl);
    if (!["http:", "https:"].includes(url.protocol))
      return { ok: false, reason: "invalid_scheme" };

    const answers = await dns.lookup(url.hostname, { all: true });
    const blocked = [
      "127.0.0.0/8",
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16",
      "169.254.0.0/16",
      "::1/128",
      "fc00::/7",
      "fe80::/10",
      "100.64.0.0/10",
    ];
    for (const a of answers) {
      if (ipRangeCheck(a.address, blocked))
        return { ok: false, reason: "blocked_ip", address: a.address };
    }
    return { ok: true, addresses: answers.map((a) => a.address) };
  } catch (e) {
    return { ok: false, reason: "dns_fail", message: e.message };
  }
}

// ♻️ Browser management
let browser = null;
const limit = pLimit(MAX_CONCURRENCY);

async function getBrowser() {
  if (!browser) {
    browser = await chromium.launch({
      headless: true,
      args: ["--no-sandbox", "--disable-setuid-sandbox"],
    });
  }
  return browser;
}

/**
 * 🧭 Utility: wait until DOM stops changing for X ms
 */
async function waitForStableDOM(page, timeout = 8000, checkInterval = 500) {
  let prevHTML = "";
  let stableTime = 0;
  const start = Date.now();

  while (Date.now() - start < timeout) {
    const html = await page.content();
    if (html === prevHTML) {
      stableTime += checkInterval;
      if (stableTime >= 1000) return; // DOM stable for 1s
    } else {
      stableTime = 0;
      prevHTML = html;
    }
    await page.waitForTimeout(checkInterval);
  }
}

/**
 * 🧩 Main render function
 */
async function renderOne(url) {
  const allowed = await isUrlAllowed(url);
  if (!allowed.ok) return { ok: false, error: allowed.reason };

  const b = await getBrowser();
  const context = await b.newContext({
    userAgent:
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0.0.0 Safari/537.36",
    javaScriptEnabled: true,
    bypassCSP: true,
    viewport: { width: 1280, height: 800 },
  });

  const page = await context.newPage();

  // 🚀 Block heavy resources for faster loads
  await page.route("**/*", (route) => {
    const type = route.request().resourceType();
    if (["image", "font", "media"].includes(type)) route.abort();
    else route.continue();
  });

  try {
    const response = await page.goto(url, {
      waitUntil: "domcontentloaded",
      timeout: PAGE_TIMEOUT,
    });

    // Wait until content is rendered (for SPAs)
    await waitForStableDOM(page, 8000);

    // Additional optional selector wait for common SPA containers
    await page
      .waitForSelector("main, #root, #app, .app", { timeout: 2000 })
      .catch(() => {});

    const htmlRaw = await page.content();
    const html =
      htmlRaw.length > MAX_HTML_BYTES
        ? htmlRaw.slice(0, MAX_HTML_BYTES)
        : htmlRaw;

    const result = {
      ok: true,
      finalUrl: page.url(),
      status: response ? response.status() : null,
      truncated: htmlRaw.length > MAX_HTML_BYTES,
      html,
    };

    await page.close();
    await context.close();
    return result;
  } catch (err) {
    await page.close().catch(() => {});
    await context.close().catch(() => {});
    return { ok: false, error: err.message };
  }
}

// 🧠 POST /render endpoint
app.post("/render", async (req, res) => {
  let urls = [];
  if (req.body.url) urls = [req.body.url];
  if (Array.isArray(req.body.urls)) urls = req.body.urls;
  if (!urls.length) return res.status(400).json({ error: "no_url_provided" });

  urls = [...new Set(urls.map((u) => u.trim()))].slice(0, 100);
  const tasks = urls.map((u) =>
    limit(() => renderOne(u).then((r) => ({ url: u, ...r })))
  );

  try {
    const results = await Promise.all(tasks);
    return res.json({ count: results.length, results });
  } catch (err) {
    return res
      .status(500)
      .json({ error: "render_failed", message: err.message });
  }
});

// 💓 Health check
app.get("/health", (req, res) => res.json({ ok: true }));

// 🧹 Graceful shutdown
process.on("SIGINT", async () => {
  console.log("SIGINT: shutting down browser...");
  if (browser) await browser.close().catch(() => {});
  process.exit(0);
});

app.listen(PORT, () =>
  console.log(`🚀 Render service running on http://localhost:${PORT}`)
);
