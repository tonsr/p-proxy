'use strict';

async function api(path, opts) {
  const r = await fetch(path, Object.assign({ cache: 'no-store', credentials: 'same-origin' }, opts || {}));
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return await r.json();
}

function esc(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function fmtBytes(n) {
  n = Number(n) || 0;
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(n < 10 ? 2 : 1)) + ' ' + u[i];
}

function fmtDur(secs) {
  secs = Number(secs) || 0;
  const d = Math.floor(secs / 86400), h = Math.floor((secs % 86400) / 3600);
  const m = Math.floor((secs % 3600) / 60), s = Math.floor(secs % 60);
  if (d > 0) return d + ' 天 ' + h + ' 小时';
  if (h > 0) return h + ' 小时 ' + m + ' 分';
  if (m > 0) return m + ' 分 ' + s + ' 秒';
  return s + ' 秒';
}

/* ---------------- 概览 ---------------- */
function initOverview() {
  let prev = null;
  const el = (id) => document.getElementById(id);
  let alive = false;

  function paint(d, now) {
    el('statusText').textContent = '运行中 · ' + (d.node || 'unknown');
    el('dot').className = 'dot' + (d.fallbacks > 0 && prev && d.fallbacks > (prev.fallbacks || 0) ? ' warn' : '');

    el('sActive').textContent = d.conns_active;
    if (prev) {
      const dt = (d.ts - prev.ts) || 1;
      const down = Math.max(0, d.bytes_out - prev.bytes_out) / dt;
      const up = Math.max(0, d.bytes_in - prev.bytes_in) / dt;
      el('sDown').innerHTML = fmtBytes(down) + '<span class="u">/s</span>';
      el('sUp').innerHTML = fmtBytes(up) + '<span class="u">/s</span>';
    }
    el('sTotal').innerHTML = fmtBytes(d.bytes_out) + ' / ' + fmtBytes(d.bytes_in);

    const onOff = (b) => b ? '开' : '关';
    const rows = [
      ['节点名', d.node || 'unknown', ''],
      ['版本', d.version || '-', ''],
      ['运行时长', fmtDur(d.uptime), ''],
      ['累计连接', String(d.conns_total) + (d.conns_rejected ? '（拒绝 ' + d.conns_rejected + '）' : ''), ''],
      ['指标采集', onOff(d.metrics), d.metrics ? 'ok' : 'muted'],
      ['日志落盘', onOff(d.log), d.log ? 'ok' : 'warn'],
      ['事件审计', onOff(d.events), d.events ? 'ok' : 'warn'],
      ['上游降级', d.fallbacks + ' 次', d.fallbacks > 0 ? 'warn' : ''],
      ['上游错误', d.upstream_errors + ' 次', d.upstream_errors > 0 ? 'err' : ''],
      ['鉴权失败', d.auth_failures + ' 次', d.auth_failures > 0 ? 'warn' : ''],
      ['资源来源', d.asset === 'disk' ? '外置目录' : '内嵌二进制', ''],
    ];
    el('nodeInfo').innerHTML = rows.map(function (r) {
      return '<div class="k">' + esc(r[0]) + '</div><div class="v ' + (r[2] || '') + '">' + esc(r[1]) + '</div>';
    }).join('');

    el('ruleCount').textContent = '共 ' + (d.rules || []).length + ' 条';
    const tb = el('rules');
    if (!d.rules || !d.rules.length) {
      tb.innerHTML = '<tr><td colspan="3" class="empty">暂无规则</td></tr>';
    } else {
      tb.innerHTML = d.rules.map(function (r) {
        const tags = (r.targets || []).map(function (t, i) {
          return '<span class="tag' + (i === 0 ? ' next' : '') + '">' + esc(t) + '</span>';
        }).join('');
        return '<tr><td class="mono">' + esc(r.name) + '</td><td>' + tags + '</td><td class="muted">' + r.domains + '</td></tr>';
      }).join('');
    }
  }

  async function tick() {
    if (!alive) return;
    try {
      const d = await api('/ui/api/overview');
      paint(d);
      prev = d;
    } catch (e) {
      el('dot').className = 'dot err';
      el('statusText').textContent = '无法连接（' + e.message + '）';
    }
  }

  alive = true;
  tick();
  setInterval(tick, 2000);
  document.addEventListener('visibilitychange', function () {
    alive = !document.hidden;
    if (alive) tick();
  });
}

/* ---------------- 配置 ---------------- */
function initConfig() {
  const ta = document.getElementById('yaml');
  const msg = document.getElementById('msg');

  function setMsg(text, ok) {
    msg.textContent = text;
    msg.className = 'msg ' + (ok ? 'ok' : 'err');
  }

  async function load() {
    ta.value = '加载中…';
    try {
      const d = await api('/ui/api/config');
      ta.value = d.yaml || '';
      setMsg('', true);
    } catch (e) {
      ta.value = '';
      setMsg('读取失败：' + e.message, false);
    }
  }

  async function save() {
    const btn = document.getElementById('btnSave');
    btn.disabled = true;
    setMsg('校验中…', true);
    try {
      const d = await api('/ui/api/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ yaml: ta.value })
      });
      if (d.ok) setMsg('已保存并生效' + (d.restart_required ? '（部分字段需重启）' : ''), true);
      else setMsg(d.error || '保存失败', false);
    } catch (e) {
      setMsg('保存失败：' + e.message, false);
    } finally {
      btn.disabled = false;
    }
  }

  document.getElementById('btnSave').addEventListener('click', save);
  document.getElementById('btnReload').addEventListener('click', load);
  ta.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); save(); }
  });
  load();
}

/* ---------------- 统计 ---------------- */
function initStats() {
  async function load() {
    const el = (id) => document.getElementById(id);
    try {
      const [s, o] = await Promise.all([api('/ui/api/stats'), api('/ui/api/overview')]);
      const rows = s.today || [];
      let total = 0;
      rows.forEach(function (r) { total += r.count || 0; });
      el('todayTotal').textContent = total;
      el('sActive').textContent = o.conns_active;
      el('sConns').textContent = o.conns_total;
      el('sAuthFail').textContent = o.auth_failures;
      const tb = el('userTable');
      if (!rows.length) {
        tb.innerHTML = '<tr><td colspan="2" class="empty">今日暂无请求</td></tr>';
      } else {
        tb.innerHTML = rows.map(function (r) {
          return '<tr><td class="mono">' + esc(r.user) + '</td><td>' + r.count + '</td></tr>';
        }).join('');
      }
    } catch (e) {
      document.getElementById('userTable').innerHTML =
        '<tr><td colspan="2" class="empty">加载失败：' + esc(e.message) + '</td></tr>';
    }
  }
  load();
  setInterval(load, 5000);
}

/* ---------------- 日志 ---------------- */
function initLogs() {
  const box = document.getElementById('logbox');
  const meta = document.getElementById('logMeta');
  let timer = null;
  let loading = false;

  async function load() {
    if (loading) return;
    loading = true;
    const level = document.getElementById('level').value;
    const q = document.getElementById('q').value.trim();
    const limit = document.getElementById('limit').value;
    const params = new URLSearchParams();
    if (level) params.set('level', level);
    if (q) params.set('q', q);
    params.set('limit', limit);
    try {
      const d = await api('/ui/api/logs?' + params.toString());
      meta.textContent = '匹配 ' + d.matched + ' 行 / 共 ' + d.total + ' 行 · ' + (d.path || '');
      if (!d.lines || !d.lines.length) {
        box.innerHTML = '<div class="empty">' + (d.error ? esc(d.error) : '没有匹配的日志') + '</div>';
      } else {
        box.innerHTML = d.lines.map(function (l) {
          const lv = esc(l.level || '');
          const ts = l.ts ? '<span class="ts">' + esc(l.ts) + '</span>' : '';
          return '<div class="logline ' + lv + '">' + ts +
            '<span class="lv ' + lv + '">' + lv + '</span>' + esc(l.msg) + '</div>';
        }).join('');
      }
    } catch (e) {
      box.innerHTML = '<div class="empty">加载失败：' + esc(e.message) + '</div>';
    } finally {
      loading = false;
    }
  }

  document.getElementById('btnRefresh').addEventListener('click', load);
  document.getElementById('level').addEventListener('change', load);
  document.getElementById('limit').addEventListener('change', load);
  let debounce = null;
  document.getElementById('q').addEventListener('input', function () {
    clearTimeout(debounce);
    debounce = setTimeout(load, 300);
  });
  document.getElementById('auto').addEventListener('change', function (e) {
    if (timer) { clearInterval(timer); timer = null; }
    if (e.target.checked) timer = setInterval(load, 3000);
  });
  load();
}

/* ---------------- 分发 ---------------- */
(function () {
  const page = document.body.getAttribute('data-page');
  if (page === 'overview') initOverview();
  else if (page === 'config') initConfig();
  else if (page === 'stats') initStats();
  else if (page === 'logs') initLogs();
})();
