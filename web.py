from __future__ import annotations

import hmac
import http.cookies
import json
import logging
import re
import resource
import sys
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, parse_qsl, urlsplit

import redact
import scorer
from db import RadarDB
from notifier import Notifier

logger = logging.getLogger(__name__)

MAX_POST_BODY_BYTES = 512 * 1024  # 512 KB cap for JSON API bodies
_HIST_LOW_RE = re.compile(r"90天史低")


def get_process_rss_mb() -> float:
    """Read current process RSS memory in MB from /proc/self/status with fallback."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(int(parts[1]) / 1024.0, 2)
    except OSError:
        pass

    try:
        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform == "darwin":
            return round(usage / (1024.0 * 1024.0), 2)
        return round(usage / 1024.0, 2)
    except Exception:
        return 0.0


def _is_safe_http_url(url: str) -> bool:
    raw = (url or "").strip()
    if not raw:
        return False
    try:
        parts = urlsplit(raw)
    except ValueError:
        return False
    return parts.scheme.lower() in ("http", "https") and bool(parts.netloc)


LOGIN_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPS Radar 登录</title>
<style>
  :root { color-scheme: dark; }
  body { margin:0; min-height:100vh; display:grid; place-items:center; background:#0d1117; color:#c9d1d9; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; }
  .box { width:min(92vw,340px); background:#161b22; border:1px solid #30363d; border-radius:10px; padding:22px; }
  h1 { margin:0 0 14px; font-size:18px; color:#f0f6fc; }
  input { width:100%; box-sizing:border-box; padding:10px 12px; border-radius:6px; border:1px solid #30363d; background:#0d1117; color:#f0f6fc; font-size:14px; }
  button { width:100%; margin-top:12px; padding:10px; border:0; border-radius:6px; background:#238636; color:#fff; font-size:14px; font-weight:600; cursor:pointer; }
  button:hover { background:#2ea043; }
  .err { margin-top:10px; color:#f85149; font-size:13px; min-height:18px; }
</style>
</head>
<body>
  <div class="box">
    <h1>VPS Radar 访问验证</h1>
    <form id="f">
      <input id="tok" type="password" placeholder="输入访问 Token" autocomplete="current-password" required>
      <button type="submit">进入看板</button>
      <div class="err" id="err"></div>
    </form>
  </div>
  <script>
    document.getElementById('f').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('err');
      err.textContent = '';
      const token = document.getElementById('tok').value.trim();
      const res = await fetch('/login', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({token})
      });
      if (res.ok) { location.href = '/'; }
      else { err.textContent = 'Token 无效'; }
    });
  </script>
</body>
</html>
"""

DASHBOARD_HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VPS & 机场情报看板</title>
<style>
  :root {
    color-scheme: dark;
    --bg: #0d1117; --card: #161b22; --line: #30363d;
    --text: #c9d1d9; --muted: #8b949e; --bright: #f0f6fc;
    --accent: #58a6ff; --green: #3fb950; --yellow: #d29922; --red: #f85149; --purple: #a371f7;
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; font-size:14px; line-height:1.5; }
  .wrap { max-width:1160px; margin:0 auto; padding:14px; }
  header { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; margin-bottom:14px; }
  header h1 { margin:0; font-size:18px; color:var(--bright); }
  .ops { display:flex; flex-wrap:wrap; gap:8px; }
  button { background:#21262d; color:var(--bright); border:1px solid var(--line); border-radius:6px; padding:6px 12px; font-size:13px; cursor:pointer; }
  button:hover { border-color:var(--accent); }
  button.primary { background:#1f6feb; border-color:#1f6feb; }
  button.primary:hover { background:#388bfd; }
  button.danger { border-color:#6e2529; color:#ffa198; }
  button.danger:hover { border-color:var(--red); background:#3d1319; }
  .stats { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; margin-bottom:12px; }
  .stat { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px; }
  .stat .k { font-size:12px; color:var(--muted); }
  .stat .v { font-size:22px; font-weight:700; color:var(--bright); margin-top:2px; }
  .stat .v.warn { color:var(--red); }
  .src-bar { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:10px 12px; margin-bottom:12px; }
  .src-bar-hd { display:flex; align-items:center; justify-content:space-between; font-size:12px; color:var(--muted); margin-bottom:6px; }
  .src-chips { display:flex; flex-wrap:wrap; gap:6px; }
  .chip { display:inline-flex; align-items:center; gap:5px; padding:2px 8px; border-radius:999px; font-size:12px; background:#0d1117; border:1px solid var(--line); color:var(--text); }
  .dot { width:7px; height:7px; border-radius:50%; display:inline-block; }
  .dot-ok { background:var(--green); }
  .dot-err { background:var(--red); }
  .dot-warn { background:var(--yellow); }
  .bar { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; margin-bottom:12px; }
  .tabs { display:flex; flex-wrap:wrap; gap:6px; }
  .tab { padding:6px 12px; border-radius:6px; background:var(--card); border:1px solid var(--line); color:var(--muted); cursor:pointer; }
  .tab.active { background:#1f6feb; border-color:#1f6feb; color:#fff; }
  .search { display:flex; gap:6px; flex:1; max-width:360px; min-width:220px; }
  .search input, .panel input { flex:1; padding:7px 10px; border-radius:6px; border:1px solid var(--line); background:#0d1117; color:var(--bright); font-size:13px; }
  .list { display:flex; flex-direction:column; gap:10px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
  .card.l3, .card.l4 { border-left:4px solid var(--red); }
  .card.l2 { border-left:4px solid var(--yellow); }
  .meta { display:flex; flex-wrap:wrap; align-items:center; gap:6px; font-size:12px; color:var(--muted); margin-bottom:6px; }
  .badge { padding:1px 7px; border-radius:999px; font-size:11px; font-weight:600; background:#21262d; color:var(--bright); border:1px solid var(--line); }
  .b-airport { border-color:var(--red); color:#ffa198; }
  .b-vps { border-color:var(--accent); color:#79c0ff; }
  .b-deal { border-color:var(--green); color:#7ee787; }
  .b-risk { background:#3d1319; border-color:var(--red); color:#ff7b72; }
  .b-prio { background:#2d1f4d; border-color:var(--purple); color:#d2a8ff; }
  .b-aff { border-color:var(--yellow); color:#e3b341; }
  .b-price { background:#112e24; border-color:var(--green); color:#7ee787; }
  .b-warn { background:#3d1f0d; border-color:var(--yellow); color:#f2cc60; }
  .title { font-size:15px; font-weight:600; color:var(--bright); margin:0 0 6px; word-break:break-word; }
  .title a { color:inherit; text-decoration:none; }
  .title a:hover { color:var(--accent); }
  .body { color:var(--text); font-size:13px; white-space:pre-wrap; word-break:break-word; margin-bottom:8px; max-height:110px; overflow:hidden; }
  .reason { font-size:12px; color:var(--muted); margin-bottom:8px; }
  .actions { display:flex; flex-wrap:wrap; gap:8px; align-items:center; }
  .actions button { padding:4px 10px; font-size:12px; }
  .actions a { font-size:12px; color:var(--accent); text-decoration:none; margin-left:auto; }
  .actions a:hover { text-decoration:underline; }
  .table-wrap { overflow-x:auto; background:var(--card); border:1px solid var(--line); border-radius:8px; }
  table { width:100%; border-collapse:collapse; font-size:13px; }
  th, td { padding:10px 12px; text-align:left; border-bottom:1px solid var(--line); white-space:nowrap; }
  th { color:var(--muted); font-weight:600; }
  .st-healthy { color:var(--green); font-weight:600; }
  .st-cf_protected { color:var(--accent); font-weight:600; }
  .st-degraded { color:var(--yellow); font-weight:600; }
  .st-down { color:var(--red); font-weight:600; }
  .panel { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:14px; margin-bottom:12px; }
  .panel h3 { margin:0 0 10px; font-size:15px; color:var(--bright); }
  .form-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(190px,1fr)); gap:8px; margin-bottom:10px; }
  .row-list { display:flex; flex-direction:column; gap:8px; margin-top:10px; }
  .row-item { display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:8px; padding:8px 10px; background:#0d1117; border:1px solid var(--line); border-radius:6px; font-size:13px; }
  .kw-list { display:flex; flex-wrap:wrap; gap:6px; margin-top:8px; }
  .kw-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; background:#0d1117; border:1px solid var(--line); border-radius:999px; font-size:12px; }
  .kw-pill button { padding:0 5px; font-size:11px; border:0; background:transparent; color:var(--muted); }
  .kw-pill button:hover { color:var(--red); }
  .chk { display:inline-flex; align-items:center; gap:6px; font-size:13px; color:var(--text); }
  .empty { text-align:center; padding:36px 12px; color:var(--muted); background:var(--card); border:1px solid var(--line); border-radius:8px; }
  .toast { position:fixed; right:16px; bottom:16px; background:#21262d; border:1px solid var(--accent); color:var(--bright); padding:8px 14px; border-radius:6px; font-size:13px; display:none; z-index:99; }
  @media (max-width:720px) {
    .stats { grid-template-columns:repeat(2,1fr); }
    .search { max-width:none; width:100%; }
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>VPS & 机场情报看板</h1>
    <div class="ops">
      <button class="primary" data-trigger="poll">立即抓取</button>
      <button data-trigger="probe">立即探活</button>
      <button data-trigger="digest">发一次日报</button>
      <button data-trigger="refresh">刷新</button>
    </div>
  </header>

  <section class="stats">
    <div class="stat"><div class="k">24h 捕获</div><div class="v" id="s-today">-</div></div>
    <div class="stat"><div class="k">24h 高优秒推</div><div class="v" id="s-push">-</div></div>
    <div class="stat"><div class="k">机场异常数</div><div class="v" id="s-abn">-</div></div>
    <div class="stat"><div class="k">常驻内存</div><div class="v" id="s-rss">-</div></div>
  </section>

  <section class="src-bar">
    <div class="src-bar-hd">
      <span>数据源健康状态</span>
      <span id="src-summary">-</span>
    </div>
    <div class="src-chips" id="src-chips"></div>
  </section>

  <section class="bar">
    <div class="tabs" id="tabs">
      <button class="tab active" data-tab="all">全部</button>
      <button class="tab" data-tab="airport">机场预警</button>
      <button class="tab" data-tab="vps">VPS 特价</button>
      <button class="tab" data-tab="deal">羊毛情报</button>
      <button class="tab" data-tab="probes">机场探活面板</button>
      <button class="tab" data-tab="watchlist">监控项管理</button>
    </div>
    <div class="search">
      <input id="q" type="search" placeholder="搜索关键词 / 商家 / 机场">
      <button id="btn-search" type="button">搜索</button>
    </div>
  </section>

  <main id="main"></main>
</div>
<div class="toast" id="toast"></div>

<script>
  let currentTab = 'all';
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, m => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
  const safeHref = (u) => {
    const raw = String(u ?? '').trim();
    if (!raw || !/^https?:\/\//i.test(raw)) return '';
    try {
      const parsed = new URL(raw);
      return (parsed.protocol === 'http:' || parsed.protocol === 'https:') ? parsed.href : '';
    } catch (_) {
      return '';
    }
  };
  const fmtTime = (ts) => {
    if (!ts) return '-';
    const d = new Date(Number(ts) * 1000);
    const pad = (n) => String(n).padStart(2, '0');
    return `${pad(d.getMonth()+1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  };
  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(window._t);
    window._t = setTimeout(() => el.style.display = 'none', 2600);
  }
  async function api(path, opts = {}) {
    const res = await fetch(path, opts);
    if (res.status === 401) { location.reload(); throw new Error('unauthorized'); }
    return res.json();
  }
  function renderSourceHealth(sources) {
    const chips = document.getElementById('src-chips');
    const summary = document.getElementById('src-summary');
    if (!sources || !sources.length) {
      summary.textContent = '暂无抓取记录';
      chips.innerHTML = '<span class="chip">等待首轮抓取</span>';
      return;
    }
    const failing = sources.filter(s => Number(s.consecutive_failures || 0) > 0).length;
    summary.textContent = `总计 ${sources.length} 源 / 正常 ${sources.length - failing} / 异常 ${failing}`;
    chips.innerHTML = sources.map(s => {
      const fails = Number(s.consecutive_failures || 0);
      const dotCls = fails >= 3 ? 'dot-err' : (fails > 0 ? 'dot-warn' : 'dot-ok');
      const label = s.source_name || s.source_key;
      const tip = fails > 0 ? `连续失败 ${fails} 次: ${s.last_error || ''}` : `最近成功: ${fmtTime(s.last_success_at)}`;
      return `<span class="chip" title="${esc(tip)}"><span class="dot ${dotCls}"></span>${esc(label)}${fails > 0 ? ` (${fails})` : ''}</span>`;
    }).join('');
  }
  async function loadStats() {
    const s = await api('/api/stats');
    document.getElementById('s-today').textContent = s.items_24h ?? 0;
    document.getElementById('s-push').textContent = s.realtime_pushed_24h ?? 0;
    const abnEl = document.getElementById('s-abn');
    abnEl.textContent = s.airport_abnormal_count ?? 0;
    abnEl.classList.toggle('warn', (s.airport_abnormal_count ?? 0) > 0);
    document.getElementById('s-rss').textContent = `${s.rss_mb ?? 0} MB`;
    renderSourceHealth(s.sources || []);
  }
  async function loadItems() {
    const q = encodeURIComponent(document.getElementById('q').value.trim());
    const cat = ['airport','vps','deal'].includes(currentTab) ? `&category=${currentTab}` : '';
    const data = await api(`/api/items?limit=80&q=${q}${cat}`);
    const items = data.items || [];
    const main = document.getElementById('main');
    if (!items.length) {
      main.innerHTML = '<div class="empty">暂无匹配情报</div>';
      return;
    }
    const catMap = {airport:'机场', vps:'VPS', deal:'羊毛'};
    main.innerHTML = '<div class="list">' + items.map(it => {
      const link = safeHref(it.canonical_url || it.url || '');
      const riskCls = it.risk_level && it.risk_level !== 'NONE' ? it.risk_level.toLowerCase() : '';
      const snippet = (it.content && it.content !== it.title) ? it.content.slice(0, 260) : '';
      const alertBadges = (it.alert_badges || []).map(b => `<span class="badge b-warn">${esc(b)}</span>`).join('');
      return `
        <article class="card ${esc(riskCls)}">
          <div class="meta">
            <span class="badge b-${esc(it.category)}">${esc(catMap[it.category] || it.category)}</span>
            ${it.category === 'airport' && it.risk_level !== 'NONE'
              ? `<span class="badge b-risk">${esc(it.risk_level)}</span>`
              : `<span class="badge">${esc(it.score)}分</span>`}
            ${it.price_badge ? `<span class="badge b-price">${esc(it.price_badge)}</span>` : ''}
            ${alertBadges}
            ${it.is_priority ? '<span class="badge b-prio">重点</span>' : ''}
            ${it.is_aff ? '<span class="badge b-aff">已洗AFF</span>' : ''}
            ${it.dup_count > 1 ? `<span class="badge">合并×${esc(it.dup_count)}</span>` : ''}
            <span>${esc(it.source_name)}</span>
            <span>${fmtTime(it.published_at || it.created_at)}</span>
          </div>
          <h2 class="title">${link ? `<a href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(it.title)}</a>` : esc(it.title)}</h2>
          ${snippet ? `<div class="body">${esc(snippet)}</div>` : ''}
          ${it.reason ? `<div class="reason">规则判定: ${esc(it.reason)}</div>` : ''}
          <div class="actions">
            <button type="button" data-action="${it.starred ? 'unstar' : 'star'}" data-id="${esc(it.id)}">${it.starred ? '已星标' : '星标'}</button>
            <button type="button" data-action="mute_source" data-id="${esc(it.id)}" data-source="${esc(it.source_name)}">静音来源</button>
            <button type="button" data-action="mute_item" data-id="${esc(it.id)}">隐藏</button>
            ${link ? `<a href="${esc(link)}" target="_blank" rel="noopener noreferrer">打开干净链接</a>` : ''}
          </div>
        </article>`;
    }).join('') + '</div>';
  }
  async function loadProbes() {
    const data = await api('/api/probes');
    const probes = data.probes || [];
    const main = document.getElementById('main');
    if (!probes.length) {
      main.innerHTML = '<div class="empty">暂无探活记录，可点击上方「立即探活」执行检测</div>';
      return;
    }
    const stMap = {healthy:'正常', cf_protected:'正常(CF盾)', degraded:'降级', down:'失联'};
    main.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>机场名称</th><th>状态</th><th>30日在线率</th><th>官网 / 耗时</th>
              <th>订阅域 / 节点</th><th>核心地区(HK/JP/SG/US)</th><th>SSL剩余</th><th>状态说明</th><th>检测时间</th>
            </tr>
          </thead>
          <tbody>
            ${probes.map(p => {
              const rc = p.region_counts || {};
              const regText = p.node_count >= 0 ? `${rc.HK ?? 0}/${rc.JP ?? 0}/${rc.SG ?? 0}/${rc.US ?? 0}` : '-';
              const fakeTag = p.fake_nodes_detected ? ' <span class="badge b-risk">假节点</span>' : '';
              return `
              <tr>
                <td><strong>${esc(p.airport_name)}</strong>${fakeTag}</td>
                <td class="st-${esc(p.health_status)}">${esc(stMap[p.health_status] || p.health_status)}</td>
                <td>${p.uptime_pct !== undefined ? esc(p.uptime_pct) + '%' : '-'}</td>
                <td>HTTP ${esc(p.http_status)} / ${esc(p.latency_ms)}ms</td>
                <td>${p.sub_domain ? esc(p.sub_domain) + ' / ' : ''}${p.node_count >= 0 ? esc(p.node_count) : '未配'}</td>
                <td>${esc(regText)}</td>
                <td>${p.ssl_days_left !== null && p.ssl_days_left !== undefined ? esc(p.ssl_days_left) + '天' : '-'}</td>
                <td style="white-space:normal;min-width:180px;">${esc(p.anomaly_reason || '-')}</td>
                <td>${fmtTime(p.checked_at)}</td>
              </tr>`;
            }).join('')}
          </tbody>
        </table>
      </div>`;
  }
  async function loadWatchlist() {
    const data = await api('/api/config/watchlist');
    const airports = data.airports || [];
    const whmcs = data.whmcs_monitors || [];
    const blocks = data.block_keywords || [];
    const main = document.getElementById('main');
    main.innerHTML = `
      <div class="panel">
        <h3>重点监控机场（编辑同名机场留空订阅链接将自动保留原密钥）</h3>
        <div class="form-grid">
          <input id="ap-name" placeholder="机场名称 (必填)">
          <input id="ap-home" placeholder="官网 URL (https://...)">
          <input id="ap-sub" type="password" placeholder="订阅 URL (可选，不回显)">
          <input id="ap-tg" placeholder="官方 TG 频道名 (可选)">
          <input id="ap-kws" placeholder="额外关键词，逗号分隔">
        </div>
        <div class="actions">
          <label class="chk"><input id="ap-prio" type="checkbox" checked> 重点关注(L2即秒推)</label>
          <button type="button" class="primary" data-wl="save_airport">保存/新增机场</button>
        </div>
        <div class="row-list">
          ${airports.length ? airports.map(a => `
            <div class="row-item">
              <div>
                <strong>${esc(a.name)}</strong>
                ${a.is_priority ? '<span class="badge b-prio">重点</span>' : ''}
                ${a.sub_configured ? `<span class="badge b-price">已配订阅(${esc(a.sub_domain || '已脱敏')})</span>` : '<span class="badge">未配订阅</span>'}
                <div style="font-size:12px;color:var(--muted);">官网: ${esc(a.homepage || '-')} | TG: ${esc(a.official_tg || '-')}</div>
              </div>
              <button type="button" class="danger" data-wl="delete_airport" data-name="${esc(a.name)}">删除</button>
            </div>`).join('') : '<div style="color:var(--muted);font-size:13px;">暂无监控机场</div>'}
        </div>
      </div>

      <div class="panel">
        <h3>WHMCS 补货直连监控</h3>
        <div class="form-grid">
          <input id="wm-name" placeholder="套餐名称 (如 DMIT-LAX-WEE)">
          <input id="wm-url" placeholder="购物车直链 (https://.../cart.php?a=add&pid=...)">
          <input id="wm-cool" type="number" value="60" placeholder="冷却分钟">
          <input id="wm-confirm" type="number" value="2" placeholder="连续确认次数">
        </div>
        <div class="actions">
          <button type="button" class="primary" data-wl="add_whmcs">新增补货监控</button>
        </div>
        <div class="row-list">
          ${whmcs.length ? whmcs.map(w => `
            <div class="row-item">
              <div>
                <strong>${esc(w.name)}</strong>
                <span class="badge">${w.enabled ? '启用' : '停用'}</span>
                <div style="font-size:12px;color:var(--muted);">${esc(w.url)} (确认 ${esc(w.confirm_count)} 次 / 冷却 ${esc(w.cooldown_minutes)}m)</div>
              </div>
              <button type="button" class="danger" data-wl="delete_whmcs" data-name="${esc(w.name)}">删除</button>
            </div>`).join('') : '<div style="color:var(--muted);font-size:13px;">暂无 WHMCS 监控项</div>'}
        </div>
      </div>

      <div class="panel">
        <h3>全局屏蔽词</h3>
        <div class="search" style="max-width:420px;">
          <input id="bk-input" placeholder="输入屏蔽词 (命中后评分归 0)">
          <button type="button" class="primary" data-wl="add_block_keyword">添加</button>
        </div>
        <div class="kw-list">
          ${blocks.map(kw => `
            <span class="kw-pill">${esc(kw)}<button type="button" data-wl="delete_block_keyword" data-name="${esc(kw)}">×</button></span>
          `).join('')}
        </div>
      </div>
    `;
  }
  async function loadView() {
    if (currentTab === 'probes') await loadProbes();
    else if (currentTab === 'watchlist') await loadWatchlist();
    else await loadItems();
  }
  async function refreshAll() {
    await Promise.all([loadStats(), loadView()]);
  }
  async function runItemAction(action, itemId, sourceName) {
    const body = {action};
    if (itemId) body.item_id = Number(itemId);
    if (sourceName) body.source_name = sourceName;
    const res = await api('/api/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body)
    });
    showToast(res.message || '操作已保存');
    await refreshAll();
  }
  async function runTrigger(action) {
    if (action === 'refresh') {
      await refreshAll();
      showToast('已刷新');
      return;
    }
    showToast('执行中...');
    const res = await api('/api/action', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action})
    });
    showToast(res.message || '执行完成');
    await refreshAll();
  }
  async function runWatchlistAction(wlAction, targetName) {
    let payload = {action: wlAction};
    if (wlAction === 'save_airport') {
      const name = document.getElementById('ap-name').value.trim();
      if (!name) { showToast('请填写机场名称'); return; }
      const kws = document.getElementById('ap-kws').value.split(/[,，]/).map(s => s.trim()).filter(Boolean);
      payload.airport = {
        name,
        homepage: document.getElementById('ap-home').value.trim(),
        sub_url: document.getElementById('ap-sub').value.trim(),
        official_tg: document.getElementById('ap-tg').value.trim().replace(/^@/, ''),
        keywords: kws.length ? kws : [name],
        is_priority: document.getElementById('ap-prio').checked
      };
    } else if (wlAction === 'delete_airport' || wlAction === 'delete_whmcs') {
      payload.name = targetName;
    } else if (wlAction === 'add_whmcs') {
      const name = document.getElementById('wm-name').value.trim();
      const url = document.getElementById('wm-url').value.trim();
      if (!name || !url) { showToast('请填写套餐名称与直链'); return; }
      payload.monitor = {
        name,
        url,
        cooldown_minutes: Number(document.getElementById('wm-cool').value || 60),
        confirm_count: Number(document.getElementById('wm-confirm').value || 2),
        enabled: true
      };
    } else if (wlAction === 'add_block_keyword') {
      const kw = document.getElementById('bk-input').value.trim();
      if (!kw) { showToast('请输入屏蔽词'); return; }
      payload.keyword = kw;
    } else if (wlAction === 'delete_block_keyword') {
      payload.keyword = targetName;
    }
    const res = await api('/api/config/watchlist', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    });
    showToast(res.message || (res.ok ? '配置已热保存' : (res.error || '保存失败')));
    await loadWatchlist();
  }
  document.addEventListener('click', (e) => {
    const tabBtn = e.target.closest('.tab[data-tab]');
    if (tabBtn) {
      document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
      tabBtn.classList.add('active');
      currentTab = tabBtn.dataset.tab;
      loadView();
      return;
    }
    const trigBtn = e.target.closest('button[data-trigger]');
    if (trigBtn) {
      runTrigger(trigBtn.dataset.trigger);
      return;
    }
    const actBtn = e.target.closest('button[data-action]');
    if (actBtn) {
      runItemAction(actBtn.dataset.action, actBtn.dataset.id || '', actBtn.dataset.source || '');
      return;
    }
    const wlBtn = e.target.closest('button[data-wl]');
    if (wlBtn) {
      runWatchlistAction(wlBtn.dataset.wl, wlBtn.dataset.name || '');
      return;
    }
    if (e.target.closest('#btn-search')) {
      loadView();
    }
  });
  document.getElementById('q').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') loadView();
  });
  refreshAll();
</script>
</body>
</html>
"""


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class RadarWebServer:
    """Lightweight stdlib HTTP server serving dashboard, watchlist editor, and JSON APIs."""

    def __init__(
        self,
        config: dict[str, Any],
        db: RadarDB,
        notifier: Notifier,
        callbacks: Optional[dict[str, Callable[..., Any]]] = None,
        config_save_callback: Optional[Callable[[dict[str, Any]], dict[str, Any]]] = None,
    ) -> None:
        self.config = config
        self.db = db
        self.notifier = notifier
        self.callbacks = dict(callbacks or {})
        if config_save_callback is not None:
            self.callbacks["on_save_watchlist"] = config_save_callback

        web_cfg = config.get("web") or {}
        self.host = str(web_cfg.get("host") or "127.0.0.1")
        self.port = int(web_cfg.get("port", 8787))
        self.access_token = str(web_cfg.get("access_token") or "").strip()
        self.ingest_secret = str(config.get("ingest_secret") or "").strip()

        self._server = _ReusableThreadingHTTPServer((self.host, self.port), self._build_handler())
        self.bound_port = int(self._server.server_address[1])

    def _collect_secret_sub_values(self) -> tuple[list[str], list[str]]:
        sub_urls: list[str] = []
        secret_tokens: list[str] = []
        for ap in self.config.get("airports") or []:
            sub = str(ap.get("sub_url") or "").strip()
            if not sub:
                continue
            sub_urls.append(sub)
            try:
                parsed = urlsplit(sub)
                for k, v in parse_qsl(parsed.query, keep_blank_values=False):
                    kl = k.lower()
                    if v and len(v) >= 4 and (
                        kl in redact.SENSITIVE_QUERY_KEYS
                        or any(tok in kl for tok in ("token", "key", "pass", "auth", "secret"))
                    ):
                        secret_tokens.append(v)
                for seg in parsed.path.split("/"):
                    if len(seg) >= 16 and not seg.isdigit():
                        secret_tokens.append(seg)
            except ValueError:
                pass
        return sub_urls, secret_tokens

    def _scrub_text(self, text: Any) -> str:
        val = str(text or "")
        if not val:
            return ""
        sub_urls, secret_tokens = self._collect_secret_sub_values()
        return redact.mask_text(val, extra_secrets=sub_urls + secret_tokens)

    def _sanitize_public_url(self, url: Any) -> str:
        raw = str(url or "").strip()
        if not _is_safe_http_url(raw):
            return ""
        sub_urls, secret_tokens = self._collect_secret_sub_values()
        for sub in sub_urls:
            if raw == sub:
                return ""
        for tok in secret_tokens:
            if tok in raw:
                return ""
        return redact.mask_url(raw)

    def _enrich_item_badges(self, row: dict[str, Any]) -> None:
        cat = str(row.get("category") or "")
        reason = str(row.get("reason") or "")
        title = str(row.get("title") or "")
        content = str(row.get("content") or "")
        price_badge = ""
        alert_badges: list[str] = []

        if cat == "vps":
            rules = self.config.get("rules") or {}
            exchange_rates = rules.get("exchange_rates") or self.config.get("exchange_rates")
            pinfo = scorer.extract_and_normalize_price(
                title,
                content,
                exchange_rates=exchange_rates,
            )
            stock_info = scorer.extract_stock_status(
                title,
                content,
                source_type=str(row.get("source_type") or ""),
            )
            is_oos = stock_info.get("status") == "out_of_stock" or ("缺货" in reason)
            if is_oos:
                alert_badges.append("缺货")

            if pinfo is not None and pinfo.get("period_known"):
                eff_val = pinfo.get("effective_annual_usd")
                if eff_val is None:
                    eff_val = pinfo.get("annual_usd")
                if eff_val is not None:
                    annual = float(eff_val)
                    if not is_oos and _HIST_LOW_RE.search(reason):
                        price_badge = f"折合 ${annual:.2f}/年 · 90天史低"
                    else:
                        price_badge = f"折合 ${annual:.2f}/年"
        elif cat == "airport":
            if "回环" in reason or "假地址" in reason:
                alert_badges.append("假节点告警")
            if "核心地区节点清零" in reason:
                alert_badges.append("核心地区清零")
            if "公告伪节点" in reason:
                alert_badges.append("公告伪节点")

        row["price_badge"] = price_badge
        row["alert_badges"] = alert_badges

    def _sanitize_item(self, item: dict[str, Any]) -> dict[str, Any]:
        row = dict(item)
        row["url"] = self._sanitize_public_url(row.get("url"))
        row["canonical_url"] = self._sanitize_public_url(row.get("canonical_url"))
        row["title"] = self._scrub_text(row.get("title"))
        row["content"] = self._scrub_text(row.get("content"))
        row["reason"] = self._scrub_text(row.get("reason"))
        self._enrich_item_badges(row)
        return row

    def _sanitize_probe(self, probe_row: dict[str, Any]) -> dict[str, Any]:
        row = dict(probe_row)
        raw_sub = str(row.pop("sub_url", "") or "").strip()
        sub_domain = ""
        if raw_sub:
            try:
                sub_domain = urlsplit(raw_sub).netloc.lower()
            except ValueError:
                sub_domain = ""
        row["sub_configured"] = bool(raw_sub)
        row["sub_domain"] = sub_domain
        row["homepage"] = self._sanitize_public_url(row.get("homepage"))
        row["anomaly_reason"] = self._scrub_text(row.get("anomaly_reason"))
        row["sub_userinfo"] = self._scrub_text(row.get("sub_userinfo"))
        raw_rc = row.get("region_counts")
        if isinstance(raw_rc, str):
            try:
                row["region_counts"] = json.loads(raw_rc)
            except json.JSONDecodeError:
                row["region_counts"] = {}
        row["fake_nodes_detected"] = bool(row.get("fake_nodes_detected"))
        return row

    def _sanitize_event(self, ev: dict[str, Any]) -> dict[str, Any]:
        row = dict(ev)
        row["evidence_url"] = self._sanitize_public_url(row.get("evidence_url"))
        row["summary"] = self._scrub_text(row.get("summary"))
        return row

    def _build_watchlist_view(self) -> dict[str, Any]:
        safe_airports: list[dict[str, Any]] = []
        for ap in self.config.get("airports") or []:
            raw_sub = str(ap.get("sub_url") or "").strip()
            sub_domain = ""
            if raw_sub:
                try:
                    sub_domain = urlsplit(raw_sub).netloc.lower()
                except ValueError:
                    sub_domain = ""
            safe_airports.append(
                {
                    "name": str(ap.get("name") or ""),
                    "homepage": self._sanitize_public_url(ap.get("homepage")),
                    "official_tg": str(ap.get("official_tg") or ""),
                    "keywords": list(ap.get("keywords") or []),
                    "is_priority": bool(ap.get("is_priority", False)),
                    "sub_configured": bool(raw_sub),
                    "sub_domain": sub_domain,
                }
            )

        safe_whmcs: list[dict[str, Any]] = []
        for mon in self.config.get("whmcs_monitors") or []:
            safe_whmcs.append(
                {
                    "name": str(mon.get("name") or ""),
                    "url": self._sanitize_public_url(mon.get("url")),
                    "out_of_stock_keywords": list(mon.get("out_of_stock_keywords") or []),
                    "in_stock_keywords": list(mon.get("in_stock_keywords") or []),
                    "cooldown_minutes": int(mon.get("cooldown_minutes", 60)),
                    "confirm_count": int(mon.get("confirm_count", 2)),
                    "enabled": bool(mon.get("enabled", True)),
                }
            )

        block_keywords = list((self.config.get("rules") or {}).get("block_keywords") or [])
        return {
            "airports": safe_airports,
            "whmcs_monitors": safe_whmcs,
            "block_keywords": block_keywords,
        }

    def _is_authenticated(self, handler: BaseHTTPRequestHandler) -> bool:
        """Authenticate strictly via Authorization: Bearer header or HttpOnly cookie (never URL query)."""
        if not self.access_token:
            return True

        auth_header = (handler.headers.get("Authorization") or "").strip()
        if auth_header.startswith("Bearer "):
            candidate = auth_header[7:].strip()
            if hmac.compare_digest(candidate, self.access_token):
                return True

        cookie_header = handler.headers.get("Cookie") or ""
        if cookie_header:
            jar = http.cookies.SimpleCookie()
            try:
                jar.load(cookie_header)
                morsel = jar.get("radar_token")
                if morsel and hmac.compare_digest(morsel.value.strip(), self.access_token):
                    return True
            except http.cookies.CookieError:
                pass
        return False

    def _build_handler(self) -> type[BaseHTTPRequestHandler]:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                logger.debug("HTTP %s - " + fmt, self.address_string(), *args)

            def _send_bytes(
                self,
                status: int,
                body: bytes,
                content_type: str,
                extra_headers: Optional[dict[str, str]] = None,
            ) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(
                self,
                status: int,
                payload: dict[str, Any],
                extra_headers: Optional[dict[str, str]] = None,
            ) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8", extra_headers)

            def _read_json_body(self) -> Optional[dict[str, Any]]:
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return None
                if length < 0 or length > MAX_POST_BODY_BYTES:
                    return None
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return None
                return data if isinstance(data, dict) else None

            def do_GET(self) -> None:
                parsed = urlsplit(self.path)
                route = parsed.path
                params = parse_qs(parsed.query)

                if route == "/healthz":
                    self._send_json(
                        HTTPStatus.OK,
                        {"status": "ok", "rss_mb": get_process_rss_mb()},
                    )
                    return

                if not parent._is_authenticated(self):
                    if route.startswith("/api/"):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    else:
                        self._send_bytes(HTTPStatus.OK, LOGIN_HTML.encode("utf-8"), "text/html; charset=utf-8")
                    return

                if route == "/" or route == "/index.html":
                    self._send_bytes(HTTPStatus.OK, DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
                    return

                if route == "/api/items":
                    q = (params.get("q") or [""])[0]
                    category = (params.get("category") or [""])[0]
                    risk_level = (params.get("risk_level") or [""])[0]
                    try:
                        min_score = int((params.get("min_score") or ["0"])[0])
                        limit = max(1, min(200, int((params.get("limit") or ["50"])[0])))
                        offset = max(0, int((params.get("offset") or ["0"])[0]))
                    except ValueError:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_query_params"})
                        return
                    starred_only = (params.get("starred") or ["0"])[0] in ("1", "true", "yes")
                    items = [
                        parent._sanitize_item(it)
                        for it in parent.db.search_items(
                            query=q,
                            category=category,
                            risk_level=risk_level,
                            min_score=min_score,
                            starred_only=starred_only,
                            limit=limit,
                            offset=offset,
                        )
                    ]
                    self._send_json(HTTPStatus.OK, {"items": items, "count": len(items)})
                    return

                if route == "/api/probes":
                    probes = parent.db.get_latest_airport_probes()
                    enriched: list[dict[str, Any]] = []
                    for p in probes:
                        stats = parent.db.get_airport_health_stats(str(p["airport_name"]), days=30)
                        row = parent._sanitize_probe(p)
                        row["uptime_pct"] = stats["uptime_pct"]
                        row["consecutive_failures"] = stats["consecutive_failures"]
                        row["alert_count"] = stats["alert_count"]
                        enriched.append(row)
                    events = [parent._sanitize_event(ev) for ev in parent.db.get_airport_events(limit=30)]
                    self._send_json(HTTPStatus.OK, {"probes": enriched, "events": events})
                    return

                if route == "/api/config/watchlist":
                    self._send_json(HTTPStatus.OK, parent._build_watchlist_view())
                    return

                if route == "/api/sources":
                    sources = parent.db.get_source_health()
                    for s in sources:
                        s["last_error"] = parent._scrub_text(s.get("last_error"))
                    self._send_json(HTTPStatus.OK, {"sources": sources})
                    return

                if route == "/api/stats":
                    summary = parent.db.get_stats_summary()
                    probes = parent.db.get_latest_airport_probes()
                    abnormal_count = sum(1 for p in probes if p.get("health_status") in ("degraded", "down"))
                    cutoff = int(time.time()) - 86400
                    recent = parent.db.search_items(include_muted=True, limit=500)
                    realtime_pushed_24h = sum(
                        1
                        for it in recent
                        if int(it.get("created_at") or 0) >= cutoff and int(it.get("pushed_realtime") or 0) == 1
                    )
                    sources = parent.db.get_source_health()
                    for s in sources:
                        s["last_error"] = parent._scrub_text(s.get("last_error"))
                    summary.update(
                        {
                            "realtime_pushed_24h": realtime_pushed_24h,
                            "airport_abnormal_count": abnormal_count,
                            "rss_mb": get_process_rss_mb(),
                            "sources": sources,
                        }
                    )
                    self._send_json(HTTPStatus.OK, summary)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_POST(self) -> None:
                parsed = urlsplit(self.path)
                route = parsed.path

                if route == "/login":
                    body = self._read_json_body()
                    if body is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                        return
                    token = str(body.get("token") or "").strip()
                    if not parent.access_token or hmac.compare_digest(token, parent.access_token):
                        cookie_val = f"radar_token={parent.access_token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000"
                        self._send_json(HTTPStatus.OK, {"ok": True}, {"Set-Cookie": cookie_val})
                    else:
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "invalid_token"})
                    return

                if route == "/api/ingest":
                    provided = (self.headers.get("X-Ingest-Secret") or "").strip()
                    if not parent.ingest_secret or not provided or not hmac.compare_digest(provided, parent.ingest_secret):
                        self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "error": "invalid_ingest_secret"})
                        return
                    body = self._read_json_body()
                    if body is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
                        return
                    on_ingest = parent.callbacks.get("on_ingest")
                    if not on_ingest:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "ingest_not_configured"})
                        return
                    result = on_ingest(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, **result})
                    return

                if not parent._is_authenticated(self):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    return

                if route == "/api/config/watchlist":
                    body = self._read_json_body()
                    if body is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": "invalid_json"})
                        return
                    saver = parent.callbacks.get("on_save_watchlist")
                    if not saver:
                        self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"ok": False, "error": "config_save_not_configured"})
                        return
                    try:
                        res = saver(body)
                        status_code = HTTPStatus.OK if res.get("ok", True) else HTTPStatus.BAD_REQUEST
                        self._send_json(status_code, {**res, "watchlist": parent._build_watchlist_view()})
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "error": str(exc)})
                    except OSError as exc:
                        logger.warning("Failed to save watchlist config: %s", redact.mask_text(str(exc)))
                        self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"ok": False, "error": "config_write_failed"})
                    return

                if route == "/api/action":
                    body = self._read_json_body()
                    if body is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
                        return
                    self._handle_api_action(body)
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def _handle_api_action(self, body: dict[str, Any]) -> None:
                action = str(body.get("action") or "").strip().lower()

                if action in ("star", "unstar"):
                    item_id = body.get("item_id")
                    if item_id is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing_item_id"})
                        return
                    ok = parent.db.set_item_starred(int(item_id), action == "star")
                    self._send_json(HTTPStatus.OK, {"ok": ok, "message": "已更新星标"})
                    return

                if action == "mute_item":
                    item_id = body.get("item_id")
                    if item_id is None:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing_item_id"})
                        return
                    ok = parent.db.set_item_muted(int(item_id), True)
                    self._send_json(HTTPStatus.OK, {"ok": ok, "message": "已隐藏条目"})
                    return

                if action == "mute_source":
                    source_name = str(body.get("source_name") or "").strip()
                    item_id = body.get("item_id")
                    if not source_name and item_id is not None:
                        item = parent.db.get_item(int(item_id))
                        if item:
                            source_name = str(item.get("source_name") or "")
                    if not source_name:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing_source_name"})
                        return
                    parent.db.add_mute_rule("source", source_name, note="Web看板静音来源")
                    if item_id is not None:
                        parent.db.set_item_muted(int(item_id), True)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": f"已静音来源: {source_name}"})
                    return

                if action == "poll":
                    fn = parent.callbacks.get("on_trigger_poll")
                    res = fn() if fn else {}
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "result": res,
                            "message": f"抓取完成: 新增 {res.get('inserted', 0)} 条，去重 {res.get('duplicates', 0)} 条",
                        },
                    )
                    return

                if action == "probe":
                    fn = parent.callbacks.get("on_trigger_probe")
                    res = fn() if fn else {}
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "result": res,
                            "message": f"探活完成: 检测 {res.get('checked', 0)} 家，异常 {res.get('abnormal', 0)} 家",
                        },
                    )
                    return

                if action == "digest":
                    fn = parent.callbacks.get("on_trigger_digest")
                    res = fn() if fn else {}
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "result": res,
                            "message": f"日报处理完成: 包含 {res.get('item_count', 0)} 条",
                        },
                    )
                    return

                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "unknown_action"})

        return Handler

    def serve_forever(self) -> None:
        logger.info("Web dashboard listening on http://%s:%d", self.host, self.bound_port)
        self._server.serve_forever(poll_interval=0.5)

    def shutdown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
