// Cloudflare Worker (Free Tier) - External X / RSS / Atom / JSON Relay for VPS Radar
//
// 2026 Practical Ingestion Options (zero VPS memory & zero VPS IP risk):
//   1. Self-hosted or 3rd-party X-to-RSS/JSON bridge (e.g. self-hosted RSSHub with cookie,
//      RSS.app, FetchRSS, OpenRSS, or custom bridge) -> put URLs in FEED_URLS below.
//   2. GitHub Actions cron (see github-actions-relay.yml) -> POST JSON directly to VPS /api/ingest
//      with header "X-Ingest-Secret: <INGEST_SECRET>" and body {"source_type":"x","items":[...]}.
//
// Environment Variables (Cloudflare Dashboard -> Settings -> Variables / Secrets):
//   INGEST_URL    : https://your-domain.example/api/ingest
//   INGEST_SECRET : Must match config.json -> ingest_secret
//   FEED_URLS     : Comma-separated RSS 2.0, Atom, or JSON list feed URLs
//   CATEGORY_HINT : Optional default category hint ("auto" | "vps" | "airport" | "deal")
//
// wrangler.toml Cron Trigger example:
//   [triggers]
//   crons = ["0/10 * * * *"]

function decodeXmlEntities(str) {
  return String(str || "")
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function stripTags(htmlStr) {
  return decodeXmlEntities(htmlStr)
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{2,}/g, "\n")
    .trim();
}

function extractTag(block, tagName) {
  const re = new RegExp(`<${tagName}\\b[^>]*>([\\s\\S]*?)<\\/${tagName}>`, "i");
  const m = block.match(re);
  return m ? decodeXmlEntities(m[1]).trim() : "";
}

function extractAtomLink(block) {
  const altMatch = block.match(/<link\b[^>]*rel=["']alternate["'][^>]*href=["']([^"']+)["'][^>]*\/?>/i)
    || block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*rel=["']alternate["'][^>]*\/?>/i);
  if (altMatch) return decodeXmlEntities(altMatch[1]).trim();
  const anyHref = block.match(/<link\b[^>]*href=["']([^"']+)["'][^>]*\/?>/i);
  if (anyHref) return decodeXmlEntities(anyHref[1]).trim();
  return extractTag(block, "link") || extractTag(block, "id");
}

function extractUrls(text) {
  const matches = String(text || "").match(/https?:\/\/[^\s<>'"()]+/gi) || [];
  return [...new Set(matches.map(u => u.replace(/[.,;:!?]+$/, "")))];
}

function parseRss2Items(xmlText, meta) {
  const items = [];
  const blocks = xmlText.match(/<item\b[\s\S]*?<\/item>/gi) || [];
  for (const raw of blocks.slice(0, 20)) {
    const title = stripTags(extractTag(raw, "title"));
    const desc = stripTags(extractTag(raw, "content:encoded") || extractTag(raw, "description"));
    const link = extractTag(raw, "link") || extractTag(raw, "guid");
    const pubDate = extractTag(raw, "pubDate") || extractTag(raw, "dc:date");
    const author = stripTags(extractTag(raw, "dc:creator") || extractTag(raw, "author"));
    const content = desc || title;
    if (!content) continue;

    items.push({
      source_type: meta.source_type,
      source_name: meta.source_name,
      author: author || meta.source_name,
      title: (title || content.split("\n")[0]).slice(0, 140),
      content: content.slice(0, 1500),
      url: link,
      external_urls: extractUrls(content),
      category_hint: meta.category_hint,
      published_at: pubDate || new Date().toISOString()
    });
  }
  return items;
}

function parseAtomEntries(xmlText, meta) {
  const items = [];
  const blocks = xmlText.match(/<entry\b[\s\S]*?<\/entry>/gi) || [];
  for (const raw of blocks.slice(0, 20)) {
    const title = stripTags(extractTag(raw, "title"));
    const body = stripTags(extractTag(raw, "content") || extractTag(raw, "summary"));
    const link = extractAtomLink(raw);
    const pubDate = extractTag(raw, "published") || extractTag(raw, "updated");
    const authorBlock = extractTag(raw, "author");
    const author = stripTags(extractTag(authorBlock, "name") || authorBlock);
    const content = body || title;
    if (!content) continue;

    items.push({
      source_type: meta.source_type,
      source_name: meta.source_name,
      author: author || meta.source_name,
      title: (title || content.split("\n")[0]).slice(0, 140),
      content: content.slice(0, 1500),
      url: link,
      external_urls: extractUrls(content),
      category_hint: meta.category_hint,
      published_at: pubDate || new Date().toISOString()
    });
  }
  return items;
}

function parseJsonItems(rawText, meta) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (_) {
    return [];
  }
  const list = Array.isArray(parsed)
    ? parsed
    : (Array.isArray(parsed.items) ? parsed.items : (Array.isArray(parsed.data) ? parsed.data : (Array.isArray(parsed.tweets) ? parsed.tweets : [])));

  const items = [];
  for (const row of list.slice(0, 25)) {
    if (!row || typeof row !== "object") continue;
    const handle = String(row.handle || row.username || "").replace(/^@/, "").trim();
    const content = String(row.content || row.content_text || row.text || row.summary || row.description || "").trim();
    const title = String(row.title || "").trim() || (content ? content.split("\n")[0].slice(0, 140) : "");
    if (!title && !content) continue;
    const url = String(row.url || row.link || row.tweet_url || "").trim();
    const ext = Array.isArray(row.external_urls) ? row.external_urls : extractUrls(content);
    items.push({
      source_type: String(row.source_type || (handle ? "x" : meta.source_type)),
      source_name: String(row.source_name || (handle ? `x:@${handle}` : meta.source_name)),
      handle,
      author: String(row.author || handle || meta.source_name),
      title: title.slice(0, 140),
      content: (content || title).slice(0, 1500),
      url,
      external_urls: ext,
      category_hint: String(row.category_hint || meta.category_hint),
      published_at: row.published_at || row.date_published || row.created_at || new Date().toISOString()
    });
  }
  return items;
}

function parseFeedPayload(rawText, contentType, meta) {
  const trimmed = String(rawText || "").trim();
  if (!trimmed) return [];
  const ct = String(contentType || "").toLowerCase();
  if (ct.includes("json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    return parseJsonItems(trimmed, meta);
  }
  if (/<entry\b/i.test(trimmed)) {
    return parseAtomEntries(trimmed, meta);
  }
  if (/<item\b/i.test(trimmed)) {
    return parseRss2Items(trimmed, meta);
  }
  return [];
}

async function fetchWithTimeout(url, options = {}, ms = 10000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, {
      ...options,
      signal: ctrl.signal,
      headers: {
        "User-Agent": "VPSRadar-CFWorker/2.0",
        ...(options.headers || {})
      }
    });
  } finally {
    clearTimeout(timer);
  }
}

async function runRelay(env) {
  const ingestUrl = String(env.INGEST_URL || "").trim();
  const secret = String(env.INGEST_SECRET || "").trim();
  const categoryHint = String(env.CATEGORY_HINT || "auto").trim();
  if (!ingestUrl || !secret) {
    return { ok: false, error: "missing INGEST_URL or INGEST_SECRET" };
  }

  const feedUrls = String(env.FEED_URLS || "")
    .split(",")
    .map(s => s.trim())
    .filter(u => /^https?:\/\//i.test(u));

  if (feedUrls.length === 0) {
    return { ok: true, forwarded: 0, note: "FEED_URLS is empty" };
  }

  const collected = [];
  const seenKeys = new Set();

  for (const feedUrl of feedUrls) {
    try {
      const resp = await fetchWithTimeout(feedUrl, { method: "GET" }, 10000);
      if (!resp.ok) continue;
      const bodyText = await resp.text();
      const host = new URL(feedUrl).hostname;
      const parsed = parseFeedPayload(bodyText, resp.headers.get("content-type"), {
        source_type: "x",
        source_name: `cf:${host}`,
        category_hint: categoryHint
      });
      for (const it of parsed) {
        const key = it.url || `${it.source_name}:${it.title}`;
        if (!seenKeys.has(key)) {
          seenKeys.add(key);
          collected.push(it);
        }
      }
    } catch (_) {
      continue;
    }
  }

  if (collected.length === 0) {
    return { ok: true, forwarded: 0 };
  }

  const postResp = await fetchWithTimeout(
    ingestUrl,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "X-Ingest-Secret": secret
      },
      body: JSON.stringify({
        source_type: "x",
        items: collected
      })
    },
    12000
  );

  const vpsBody = await postResp.json().catch(() => ({ status: postResp.status }));
  return { ok: postResp.ok, forwarded: collected.length, vps_response: vpsBody };
}

export default {
  async scheduled(_event, env, ctx) {
    ctx.waitUntil(runRelay(env));
  },

  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/trigger") {
      const secret = String(request.headers.get("X-Ingest-Secret") || "").trim();
      if (!env.INGEST_SECRET || secret !== env.INGEST_SECRET) {
        return new Response(JSON.stringify({ ok: false, error: "unauthorized" }), {
          status: 401,
          headers: { "Content-Type": "application/json" }
        });
      }
      const result = await runRelay(env);
      return new Response(JSON.stringify(result), {
        status: result.ok ? 200 : 500,
        headers: { "Content-Type": "application/json" }
      });
    }
    return new Response("vps-radar worker ready", { status: 200 });
  }
};
