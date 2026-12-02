'use strict';

/* UI 根路径：从当前地址推导，不写死 web_ui.path */
const UI_ROOT = (function () {
  if (typeof window !== 'undefined' && window.PXY_UI_ROOT != null) return window.PXY_UI_ROOT;
  var p = location.pathname.replace(/\/+$/, '');
  return p.replace(/\/(config|stats|logs|rules|users|dns)$/, '');
})();

let tunnelStatus = {};

async function api(sub, opts) {
  const r = await fetch(UI_ROOT + '/' + sub, Object.assign({ cache: 'no-store', credentials: 'same-origin' }, opts || {}));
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

/* ================= YAML 行级工具 =================
 * 目标：表单改值只替换目标行，注释、字段顺序、其它行原样保留。
 * 不支持 flow 风格与多行字符串的写入，遇到就回退到 YAML 视图提示。
 */

function yamlVal(s) {
  if (s === 'null' || s === '~') return null;
  if (s === 'true') return true;
  if (s === 'false') return false;
  if (/^-?\d+$/.test(s)) return parseInt(s, 10);
  if (/^-?\d*\.\d+$/.test(s)) return parseFloat(s);
  if (s.length >= 2 && s.charAt(0) === "'" && s.charAt(s.length - 1) === "'")
    return s.slice(1, -1).replace(/''/g, "'");
  if (s.length >= 2 && s.charAt(0) === '"' && s.charAt(s.length - 1) === '"') {
    try { return JSON.parse(s); } catch (e) { return s.slice(1, -1); }
  }
  return s;
}

/* 扫描标量行，返回 path -> {line, indent, key, parent, value, comment} */
function yamlScan(text) {
  const lines = String(text).split('\n');
  const map = Object.create(null);
  const stack = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const t = line.trim();
    if (!t || t.charAt(0) === '#') continue;
    if (t.charAt(0) === '-') {
      const ind = line.length - line.replace(/^\s+/, '').length;
      while (stack.length && stack[stack.length - 1].indent >= ind) stack.pop();
      stack.push({ indent: ind, key: '__list__' });
      continue;
    }
    const m = /^(\s*)([A-Za-z0-9_.\-]+):[ \t]*(.*)$/.exec(line);
    if (!m) continue;
    const indent = m[1].length;
    const key = m[2];
    let rest = m[3] || '';
    while (stack.length && stack[stack.length - 1].indent >= indent) stack.pop();
    const path = stack.map(function (s) { return s.key; }).concat(key).join('.');

    let val = rest, comment = '';
    if (rest.charAt(0) !== '"' && rest.charAt(0) !== "'") {
      const ci = rest.indexOf(' #');
      if (ci >= 0) { val = rest.slice(0, ci); comment = rest.slice(ci); }
    }
    val = val.trim();

    if (val === '') {
      stack.push({ indent: indent, key: key });
      map[path] = { line: i, indent: indent, key: key, parent: true };
    } else {
      map[path] = {
        line: i, indent: indent, key: key, parent: false,
        value: yamlVal(val), comment: comment, flow: /^[\[{]/.test(val)
      };
    }
  }
  return map;
}

function yamlFmtStr(s) {
  s = String(s == null ? '' : s);
  if (s === '') return 'null';
  const needQuote =
    /^(true|false|null|~|yes|no|on|off)$/i.test(s) ||
    /^-?\d+(\.\d+)?$/.test(s) ||
    /^\s|\s$/.test(s) ||
    /[:#\[\]{}&*!|>'"%@`,]/.test(s) ||
    s.charAt(0) === '-';
  if (!needQuote) return s;
  return "'" + s.replace(/'/g, "''") + "'";
}

function yamlBody(type, v) {
  if (type === 'bool') return v ? 'true' : 'false';
  if (type === 'num') {
    const n = Number(v);
    return isFinite(n) ? String(n) : '0';
  }
  return yamlFmtStr(v);
}

/* 已有字段：整行替换（保留缩进与行尾注释） */
function yamlSet(text, path, type, v) {
  const map = yamlScan(text);
  const e = map[path];
  if (!e || e.parent) return null;
  if (e.flow) return null;
  const lines = String(text).split('\n');
  lines[e.line] = ' '.repeat(e.indent) + e.key + ': ' + yamlBody(type, v) + (e.comment || '');
  return lines.join('\n');
}

/* 缺失字段：插到父节点子块末尾 */
function yamlInsert(text, path, type, v) {
  const lines = String(text).split('\n');
  const parts = String(path).split('.');
  const key = parts.pop();
  const parentPath = parts.join('.');
  const map = yamlScan(text);
  const p = map[parentPath];
  if (!p || !p.parent) return null;

  let end = p.line + 1;
  let childIndent = -1;
  for (let i = p.line + 1; i < lines.length; i++) {
    const ln = lines[i];
    if (!ln.trim()) continue;
    const ind = ln.length - ln.replace(/^\s+/, '').length;
    if (ind <= p.indent) break;
    if (childIndent < 0) childIndent = ind;
    end = i + 1;
  }
  if (childIndent < 0) childIndent = p.indent + 2;
  lines.splice(end, 0, ' '.repeat(childIndent) + key + ': ' + yamlBody(type, v));
  return lines.join('\n');
}

/* ================= 配置分区 schema ================= */
/* 按“生效方式”划分：basic 全是启动期配置（改完必须重启），upstream 全是热生效 */
/* 启动期字段：保存后必须重启才生效。其余（规则、隧道、接入控制）保存即热应用。 */
const COLD = [
  'proxy_server.bind_address', 'proxy_server.bind_port', 'proxy_server.no_tls_enable',
  'proxy_server.tls_enable', 'proxy_server.tls_cert_file', 'proxy_server.tls_key_file',
  'proxy_server.tls_bind_port', 'proxy_server.max_conn', 'proxy_server.upstream_timeout_ms',
  'proxy_server.failover_switch_back_secs', 'proxy_server.node_name', 'proxy_server.metrics_enable',
  'proxy_server.prometheus_enable', 'proxy_server.metrics_path', 'proxy_server.healthz_enable',
  'proxy_server.healthz_path', 'proxy_server.log.'
];

const ZONES = [
  {
    id: 'basic',
    title: '基本信息',
    badge: '部分需重启',
    badgeClass: 'restart',
    desc: '服务身份、监听、TLS、连接限额、可观测性与日志是启动期配置，保存后需重启进程；接入与访问控制保存即生效。',
    fields: [
      { k: 'proxy_server.node_name', label: '节点名', type: 'str', desc: '会带进上游超时等错误信息，便于定位是哪份配置' },
      { k: 'proxy_server.bind_address', label: '监听地址', type: 'str', desc: '0.0.0.0 对外提供接入，127.0.0.1 只给本机' },
      { k: 'proxy_server.bind_port', label: '监听端口', type: 'num' },
      { k: 'proxy_server.no_tls_enable', label: '明文监听', type: 'bool' },
      { k: 'proxy_server.tls_enable', label: '启用 TLS', type: 'bool' },
      { k: 'proxy_server.tls_cert_file', label: '证书文件', type: 'str' },
      { k: 'proxy_server.tls_key_file', label: '私钥文件', type: 'str' },
      { k: 'proxy_server.tls_bind_port', label: 'TLS 端口', type: 'num', desc: '留空默认监听端口 +1' },
      { k: 'proxy_server.max_conn', label: '最大连接数', type: 'num', desc: '0 表示不限制' },
      { k: 'proxy_server.upstream_timeout_ms', label: '上游建连超时', type: 'num', unit: 'ms' },
      { k: 'proxy_server.failover_switch_back_secs', label: '降级后回切', type: 'num', unit: '秒', desc: '0 表示永不回切' },
      { k: 'proxy_server.metrics_enable', label: '指标采集', type: 'bool' },
      { k: 'proxy_server.prometheus_enable', label: 'Prometheus 导出', type: 'bool', desc: '依赖指标采集' },
      { k: 'proxy_server.metrics_path', label: '指标路径', type: 'str' },
      { k: 'proxy_server.healthz_enable', label: '健康检查', type: 'bool' },
      { k: 'proxy_server.healthz_path', label: '健康检查路径', type: 'str' },
      { k: 'proxy_server.log.enable', label: '落盘日志', type: 'bool', desc: '关闭后只保留 stderr 关键事件' },
      { k: 'proxy_server.log.level', label: '级别', type: 'enum', opts: ['trace', 'debug', 'info', 'warn', 'error'] },
      { k: 'proxy_server.log.path', label: '文件路径', type: 'str' },
      { k: 'proxy_server.log.encoding', label: '格式', type: 'enum', opts: ['json', 'text'] },
      { k: 'proxy_server.log.rolling', label: '滚动', type: 'enum', opts: ['never', 'minutely', 'hourly', 'daily'] },
      { k: 'proxy_server.log.max_files', label: '保留份数', type: 'num' }
    ],
    subs: [
      {
        title: '接入与访问控制',
        note: 'proxy_server',
        fields: [
          { k: 'proxy_server.enable', label: '启用服务', type: 'bool' },
          { k: 'proxy_server.http_proxy_enable', label: 'HTTP 代理', type: 'bool' },
          { k: 'proxy_server.https_proxy_enable', label: 'HTTPS CONNECT', type: 'bool' },
          { k: 'proxy_server.socks5_proxy_enable', label: 'SOCKS5 代理', type: 'bool' },
          { k: 'proxy_server.ws_proxy.enable', label: 'WS 接入端点', type: 'bool' },
          { k: 'proxy_server.ws_proxy.path', label: 'WS 路径', type: 'str' },
          { k: 'proxy_server.ws_proxy.rate_limit_per_minute', label: 'WS 限速', type: 'num', unit: '次/分', desc: '按客户端 IP，0 表示不限制' },
          { k: 'proxy_server.web_ui.enable', label: '启用 Web UI', type: 'bool' },
          { k: 'proxy_server.web_ui.path', label: 'UI 路径', type: 'str', desc: '改完当前地址立即失效，用新路径重新打开' },
          { k: 'proxy_server.web_ui.assets_dir', label: '外置资源目录', type: 'str', desc: '留空则用编译期内嵌版本' },
          { k: 'proxy_server.allow_anonymous', label: '允许匿名', type: 'bool', desc: '仅在可信内网开启' },
          { k: 'proxy_server.allow_direct_access', label: '允许直连兜底', type: 'bool', desc: '未命中规则时是否放行直连' },
          { k: 'proxy_server.direct_access_mode', label: '直连模式', type: 'enum', opts: ['white', 'black'], desc: '白名单放行所列目标，黑名单拦截所列目标' }
        ]
      }
    ]
  },
  {
    id: 'upstream',
    title: '上游规则',
    badge: '立即生效',
    badgeClass: 'live',
    desc: '规则表与端口隧道。保存后热替换运行中的规则，端口隧道按需增删监听，不用重启。',
    fields: [],
    tables: true
  }
];

/* ---------------- 吞吐曲线 ---------------- */
const sparkHist = { down: [], up: [] };
const SPARK_POINTS = 60;

function pushHist(down, up) {
  sparkHist.down.push(down);
  sparkHist.up.push(up);
  while (sparkHist.down.length > SPARK_POINTS) {
    sparkHist.down.shift();
    sparkHist.up.shift();
  }
  drawSpark();
}

/* 中点二次贝塞尔，折线也能顺滑 */
function smoothD(pts) {
  if (!pts.length) return '';
  const f = (n) => Number(n).toFixed(1);
  if (pts.length === 1) return 'M' + f(pts[0][0]) + ',' + f(pts[0][1]);
  let d = 'M' + f(pts[0][0]) + ',' + f(pts[0][1]);
  for (let i = 1; i < pts.length - 1; i++) {
    const xc = (pts[i][0] + pts[i + 1][0]) / 2;
    const yc = (pts[i][1] + pts[i + 1][1]) / 2;
    d += ' Q' + f(pts[i][0]) + ',' + f(pts[i][1]) + ' ' + f(xc) + ',' + f(yc);
  }
  const last = pts[pts.length - 1];
  d += ' L' + f(last[0]) + ',' + f(last[1]);
  return d;
}

function drawSpark() {
  const svg = document.getElementById('spark');
  if (!svg) return;
  const n = sparkHist.down.length;
  const W = 1000, H = 172, PAD = 8;
  const all = sparkHist.down.concat(sparkHist.up);
  const peak = Math.max.apply(null, all.length ? all : [1]);
  const yMax = peak * 1.18 || 1;
  const xs = (i) => (n <= 1 ? 0 : (i / (n - 1)) * W);
  const ys = (v) => H - (v / yMax) * (H - PAD * 2) - PAD;

  let body = '';
  for (let k = 0; k <= 4; k++) {
    const y = (H / 4) * k;
    body += '<line class="gridline" x1="0" y1="' + y + '" x2="' + W + '" y2="' + y + '"/>';
  }

  if (n >= 2) {
    const pts = (arr) => arr.map((v, i) => [xs(i), ys(v)]);
    const dDown = smoothD(pts(sparkHist.down));
    const dUp = smoothD(pts(sparkHist.up));
    body += '<path class="area up" d="' + dUp + ' L' + W + ',' + H + ' L0,' + H + ' Z"/>';
    body += '<path class="area down" d="' + dDown + ' L' + W + ',' + H + ' L0,' + H + ' Z"/>';
    body += '<path class="line up" d="' + dUp + '"/>';
    body += '<path class="line down" d="' + dDown + '"/>';
  }

  svg.innerHTML =
    '<defs>' +
      '<linearGradient id="gDown" x1="0" y1="0" x2="0" y2="1">' +
        '<stop offset="0%" stop-color="#22d3ee" stop-opacity=".26"/>' +
        '<stop offset="100%" stop-color="#22d3ee" stop-opacity="0"/>' +
      '</linearGradient>' +
      '<linearGradient id="gUp" x1="0" y1="0" x2="0" y2="1">' +
        '<stop offset="0%" stop-color="#8b5cf6" stop-opacity=".22"/>' +
        '<stop offset="100%" stop-color="#8b5cf6" stop-opacity="0"/>' +
      '</linearGradient>' +
    '</defs>' + body;

  const cd = document.getElementById('cDown');
  const cu = document.getElementById('cUp');
  if (cd) cd.textContent = fmtBytes(sparkHist.down[n - 1] || 0) + '/s';
  if (cu) cu.textContent = fmtBytes(sparkHist.up[n - 1] || 0) + '/s';
  const emp = document.getElementById('chartEmpty');
  if (emp) emp.style.display = n >= 2 ? 'none' : 'flex';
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
      pushHist(down, up);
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
      const d = await api('api/overview');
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

/* ---------------- 配置：结构化表单 + YAML ---------------- */
function initConfig() {
  const ta = document.getElementById('yaml');
  const msg = document.getElementById('msg');
  const formBody = document.getElementById('formBody');
  const dirtyEl = document.getElementById('dirty');
  const btnSave = document.getElementById('btnSave');
  let yamlText = '';
  let dirty = false;

  function setMsg(text, ok) {
    msg.textContent = text;
    msg.className = 'msg ' + (ok ? 'ok' : 'err');
  }

  function markDirty(v) {
    dirty = v;
    dirtyEl.textContent = v ? '有未保存修改' : '';
    btnSave.classList.toggle('accent', v);
  }

  function fieldInput(f, e, map) {
    const known = map[f.k] && !map[f.k].parent;
    const v = known ? map[f.k].value : null;
    const id = 'f_' + f.k.replace(/\./g, '_');
    let control = '';
    if (f.type === 'bool') {
      control = '<label class="sw"><input type="checkbox" id="' + id + '" data-k="' + esc(f.k) +
        '" data-type="bool"' + (v === true ? ' checked' : '') + '><span class="track"></span></label>';
    } else if (f.type === 'num') {
      control = '<input type="number" id="' + id + '" data-k="' + esc(f.k) + '" data-type="num" value="' +
        (v === null || v === undefined ? '' : esc(v)) + '">';
    } else if (f.type === 'enum') {
      control = '<select id="' + id + '" data-k="' + esc(f.k) + '" data-type="str">' +
        f.opts.map(function (o) {
          return '<option value="' + esc(o) + '"' + (String(v) === o ? ' selected' : '') + '>' + esc(o) + '</option>';
        }).join('') + '</select>';
    } else {
      control = '<input type="text" id="' + id + '" data-k="' + esc(f.k) + '" data-type="str" value="' +
        (v === null || v === undefined ? '' : esc(v)) + '"' + (v === null ? ' placeholder="未设置（null）"' : '') + '>';
    }
    return '<div class="frow' + (known ? '' : ' undef') + '">' +
      '<label for="' + id + '">' + esc(f.label) + '</label>' +
      '<div class="fctl">' + control +
      (f.unit ? '<span class="unit">' + esc(f.unit) + '</span>' : '') +
      (known ? '' : '<span class="unit">未写入</span>') +
      '</div>' +
      (f.desc ? '<div class="fdesc">' + esc(f.desc) + '</div>' : '') +
      '</div>';
  }

  /* ---- 规则表（config.rules）结构化编辑 ----
   * 只做文本级改写：命中哪条规则就只重写那一条，其它条目、注释、其它段落原样保留。
   */
  const rulesState = { start: -1, end: 0, indent: 2, inline: '', items: [] };

  function yamlScalar(s) {
    s = String(s == null ? '' : s);
    if (!s) return '""';
    if (/^[-?:,\[\]{}#&*!|>'"%@`]/.test(s) || /^\s|\s$/.test(s) ||
        /:\s/.test(s) || / #/.test(s) || /[\n\r\t]/.test(s)) {
      return '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';
    }
    return s;
  }

  function unq(s) {
    s = String(s == null ? '' : s).trim();
    if (s.length >= 2 && s.charAt(0) === '"' && s.charAt(s.length - 1) === '"') {
      try { return JSON.parse(s); } catch (e) { return s.slice(1, -1); }
    }
    if (s.length >= 2 && s.charAt(0) === "'" && s.charAt(s.length - 1) === "'") {
      return s.slice(1, -1).replace(/''/g, "'");
    }
    return s;
  }

  /* ---- tunnels：挂在规则下的端口隧道 ----
   * 在本机 bind_address 上监听，经上游转发到 target。旧键名 websocket-tunnel 仍可读取，写出统一用 tunnels。
   */
  function twSet(tw, k, v) {
    v = unq(v);
    if (k === 'tunnel_name') tw.tunnel_name = v;
    else if (k === 'name') tw.name = v;
    else if (k === 'target') tw.target = v;
    else if (k === 'type') tw.type = (v === 'tcp' ? 'tcp' : 'ssh');
    else if (k === 'bind_address') tw.bind_address = v;
    else if (k === 'user') tw.user = v;
    else if (k === 'auto_connect') tw.auto_connect = (v === 'true');
  }

  function twEmpty() {
    return { tunnel_name: '', name: '', target: '', type: 'tcp', bind_address: '', user: '', auto_connect: false };
  }

  function twSplit(it) {
    const ex = it.extra || [];
    let s = -1;
    for (let i = 0; i < ex.length; i++) {
      if (/^(?:websocket-tunnel|tunnels):/.test(ex[i])) { s = i; break; }
    }
    it.tunnels = [];
    if (s < 0) return;
    let e = s + 1;
    for (; e < ex.length; e++) {
      const ln = ex[e];
      if (!ln.trim()) continue;
      if (/^-/.test(ln)) continue;
      if (/^\s/.test(ln)) continue;
      break;
    }
    const head = /^(?:websocket-tunnel|tunnels):\s*(.*)$/.exec(ex[s]);
    it.extra = ex.slice(0, s).concat(ex.slice(e));
    if (head && /^(null|~|\[\])$/.test(head[1].trim())) return;
    let tw = null;
    for (let i = s + 1; i < e; i++) {
      const ln = ex[i], t = ln.trim();
      if (!t || t.charAt(0) === '#') continue;
      const ind = ln.length - ln.replace(/^\s+/, '').length;
      if (/^-/.test(t) && ind === 0) {
        if (tw) it.tunnels.push(tw);
        tw = twEmpty();
        const m = /^-\s*([A-Za-z_-]+):\s*(.*)$/.exec(t);
        if (m) twSet(tw, m[1], m[2]);
        continue;
      }
      if (!tw) continue;
      const m = /^([A-Za-z_-]+):\s*(.*)$/.exec(t);
      if (m) twSet(tw, m[1], m[2]);
    }
    if (tw) it.tunnels.push(tw);
  }

  function twToLines(tws) {
    if (!tws || !tws.length) return ['tunnels: null'];
    const out = ['tunnels:'];
    tws.forEach(function (t) {
      out.push('- tunnel_name: ' + yamlScalar(t.tunnel_name));
      out.push('  name: ' + yamlScalar(t.name));
      out.push('  target: ' + yamlScalar(t.target));
      out.push('  type: tcp');
      if (t.bind_address) out.push('  bind_address: ' + yamlScalar(t.bind_address));
    });
    return out;
  }

  function parseRules(text) {
    const lines = String(text == null ? '' : text).split('\n');
    const st = { start: -1, end: 0, indent: 2, inline: '', items: [], lines: lines };
    let start = -1;
    for (let i = 0; i < lines.length; i++) {
      const m = /^(\s*)rules:\s*(.*)$/.exec(lines[i]);
      if (m) { start = i; st.indent = m[1].length; st.inline = m[2].trim(); break; }
    }
    if (start < 0) return st;
    st.start = start;
    let last = start;
    for (let i = start + 1; i < lines.length; i++) {
      const ln = lines[i];
      if (!ln.trim()) continue;
      const ind = ln.length - ln.replace(/^\s+/, '').length;
      const isItem = /^-/.test(ln.trim());
      if (ind < st.indent || (ind === st.indent && !isItem)) break;
      last = i;
    }
    st.end = last + 1;

    let cur = null, itemInd = -1;
    for (let i = start + 1; i < st.end; i++) {
      const ln = lines[i];
      const t = ln.trim();
      if (!t || t.charAt(0) === '#') {
        if (cur) { cur.raw.push(ln); cur.extra.push(ln); }
        continue;
      }
      const ind = ln.length - ln.replace(/^\s+/, '').length;
      if (/^-(\s|$)/.test(t) && (itemInd < 0 || ind <= itemInd)) {
        if (cur) st.items.push(cur);
        itemInd = ind;
        cur = { ind: ind, name: '', target: '', domains: '', extra: [], raw: [ln], dirty: false };
        const nm = /^-\s*name:\s*(.*)$/.exec(t);
        if (nm) cur.name = unq(nm[1]);
        continue;
      }
      if (!cur) continue;
      cur.raw.push(ln);
      const fm = /^([A-Za-z0-9_.-]+):\s?(.*)$/.exec(t);
      if (fm && ind === itemInd + 2) {
        const k = fm[1], v = fm[2];
        if (k === 'name') cur.name = unq(v);
        else if (k === 'target') cur.target = unq(v);
        else if (k === 'domains') cur.domains = unq(v);
        else cur.extra.push(ln.slice(itemInd + 2));
      } else {
        const keep = Math.max(0, Math.min(ind, itemInd + 2));
        cur.extra.push(ln.slice(keep));
      }
    }
    if (cur) st.items.push(cur);
    st.items.forEach(twSplit);
    return st;
  }

  function rulesToText(st) {
    const base = ' '.repeat(st.indent);
    if (!st.items.length) return [base + 'rules: []'];
    const out = [base + 'rules:'];
    st.items.forEach(function (it) {
      if (!it.dirty && it.raw.length) { Array.prototype.push.apply(out, it.raw); return; }
      const ind = ' '.repeat(it.ind);
      const fld = ' '.repeat(it.ind + 2);
      out.push(ind + '- name: ' + yamlScalar(it.name));
      if (it.target) out.push(fld + 'target: ' + yamlScalar(it.target));
      if (it.domains) out.push(fld + 'domains: ' + yamlScalar(it.domains));
      const tail = it.extra.concat(twToLines(it.tunnels));
      tail.forEach(function (l) { out.push(l === '' ? '' : fld + l); });
    });
    return out;
  }

  function syncRules() {
    const st = rulesState;
    if (st.start < 0) return;
    const lines = String(yamlText).split('\n');
    const next = lines.slice(0, st.start).concat(rulesToText(st), lines.slice(st.end)).join('\n');
    if (next === yamlText) return;
    yamlText = next;
    ta.value = yamlText;
    markDirty(true);
    const re = parseRules(yamlText);
    st.start = re.start; st.end = re.end; st.indent = re.indent; st.inline = re.inline;
  }

  /* ---- 规则表 / 端口隧道：表格 + 弹窗编辑 ---- */

  function isWs(t) { return /^wss?:\/\//i.test(String(t || '').trim()); }

  function upstreamKind(t) {
    const v = String(t || '').trim().toLowerCase();
    if (/^wss:\/\//.test(v)) return { cls: 'ws', label: 'WSS' };
    if (/^ws:\/\//.test(v)) return { cls: 'ws', label: 'WS' };
    if (/^https?:\/\//.test(v)) return { cls: 'http', label: 'HTTP' };
    if (/^socks5/i.test(v)) return { cls: 'socks', label: 'SOCKS5' };
    if (!v || v === 'direct') return { cls: 'direct', label: '直连' };
    const m = /^([a-z0-9]+)/.exec(v);
    return { cls: 'other', label: m ? m[1].toUpperCase() : '其他' };
  }

  function shorten(s, n) {
    s = String(s || '');
    return s.length > n ? s.slice(0, n - 1) + '…' : s;
  }

  function splitDomains(s) {
    return String(s || '').split(',').map(function (x) { return x.trim(); }).filter(Boolean);
  }

  /* 把 extra 拆成 headers / wss-ech 两个块，其余行按原序保留 */
  function splitExtra(extra) {
    const other = [], headers = [], ech = [];
    let cur = other;
    (extra || []).forEach(function (ln) {
      const t = ln.trim();
      const ind = ln.length - ln.replace(/^\s+/, '').length;
      // 只有 "键: ..." 形式的顶层键才算块边界；"- 'Host: x'" 这类序列项即便缩进为 0 也随当前块走
      if (t && t.charAt(0) !== '#' && ind === 0 && /^[A-Za-z_][A-Za-z0-9_.-]*:/.test(t)) {
        if (/^headers:/.test(t)) cur = headers;
        else if (/^wss-ech:/.test(t)) cur = ech;
        else cur = other;
      }
      cur.push(ln);
    });
    return { other: other, headers: headers, ech: ech };
  }

  function blockLines(text) {
    const out = String(text || '').replace(/\r/g, '').split('\n');
    while (out.length && !out[0].trim()) out.shift();
    while (out.length && !out[out.length - 1].trim()) out.pop();
    return out;
  }

  function rulesTable() {
    const items = rulesState.items || [];
    let h = '<div class="tblwrap"><div class="tbl-head"><span>共 <b>' + items.length +
      '</b> 条规则</span><button type="button" class="btn-mini" data-act="rule-new">+ 新增规则</button></div>';
    if (!items.length) {
      return h + '<div class="tbl-empty">暂无规则。未命中的请求按直连策略处理。</div></div>';
    }
    h += '<table class="tbl"><thead><tr><th>规则名</th><th>上游地址</th><th>匹配域</th>' +
      '<th class="num">隧道</th><th class="c-act"></th></tr></thead><tbody>';
    items.forEach(function (it, i) {
      const dm = splitDomains(it.domains);
      const kd = upstreamKind(it.target);
      const ntw = (it.tunnels || []).length;
      h += '<tr>' +
        '<td class="c-name">' + esc(it.name || '（未命名）') + '</td>' +
        '<td class="c-target"><span class="kbadge ' + kd.cls + '">' + kd.label + '</span>' +
          '<span class="mono" title="' + esc(it.target || '') + '">' + esc(shorten(it.target, 40)) + '</span></td>' +
        '<td class="c-dom">' + (dm.length
          ? esc(dm[0]) + (dm.length > 1 ? '<em> +' + (dm.length - 1) + '</em>' : '')
          : '<span class="dim">—</span>') + '</td>' +
        '<td class="num">' + (ntw ? ntw : '<span class="dim">—</span>') + '</td>' +
        '<td class="c-act">' +
          '<button type="button" class="btn-mini" data-act="rule-edit" data-ri="' + i + '">编辑</button>' +
          '<button type="button" class="btn-mini danger" data-act="rule-del" data-ri="' + i + '">删除</button>' +
        '</td></tr>';
    });
    return h + '</tbody></table></div>';
  }

  /* ---- 隧道：卡片列表 ---- */

  function hostOf(addr) {
    const s = String(addr || '').trim();
    if (s.charAt(0) === '[') { const i = s.indexOf(']'); return i > 0 ? s.slice(1, i) : s; }
    const i = s.lastIndexOf(':');
    return i > 0 ? s.slice(0, i) : s;
  }

  function ipToInt(ip) {
    const p = String(ip).split('.');
    if (p.length !== 4) return null;
    let n = 0;
    for (let i = 0; i < 4; i++) {
      const v = Number(p[i]);
      if (!(v >= 0 && v <= 255)) return null;
      n = n * 256 + v;
    }
    return n;
  }

  function cidrHit(cidr, ip) {
    const parts = String(cidr).split('/');
    const base = ipToInt(parts[0]), tgt = ipToInt(ip);
    if (base == null || tgt == null) return false;
    const bits = Number(parts[1]);
    if (!(bits >= 0 && bits <= 32)) return false;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((base & mask) >>> 0) === ((tgt & mask) >>> 0);
  }

  function domainCovers(list, host) {
    const low = String(host || '').toLowerCase();
    return (list || []).some(function (d) {
      const dd = String(d).trim().toLowerCase();
      if (!dd) return false;
      if (dd === low || dd === '*' + low) return true;
      if (dd.indexOf('*.') === 0) return low === dd.slice(2) || low.endsWith(dd.slice(1));
      if (dd.indexOf('/') > 0) return cidrHit(dd, low);
      return false;
    });
  }

  function nextLocalPort() {
    const used = {};
    (rulesState.items || []).forEach(function (it) {
      (it.tunnels || []).forEach(function (t) {
        const m = String(t.bind_address || '').match(/:(\d+)\s*$/);
        if (m) used[Number(m[1])] = 1;
      });
    });
    for (let p = 20000; p < 20100; p++) if (!used[p]) return '127.0.0.1:' + p;
    return '127.0.0.1:20200';
  }

  function autoTunnelName(addr, rule, skipIdx) {
    const h = hostOf(addr).replace(/[^0-9A-Za-z]+/g, '-').replace(/^-+|-+$/g, '').toLowerCase() || 'tunnel';
    const p = (String(addr).match(/:(\d+)\s*$/) || [])[1] || '';
    const base = (h + (p ? '-' + p : '')).slice(0, 40);
    const used = {};
    (rule.tunnels || []).forEach(function (x, i) { if (i !== skipIdx) used[String(x.tunnel_name || '')] = 1; });
    let n = base, k = 2;
    while (used[n]) n = base + '-' + (k++);
    return n;
  }

  function tunnelsTable() {
    const rows = [];
    (rulesState.items || []).forEach(function (it, ri) {
      (it.tunnels || []).forEach(function (t, ti) { rows.push({ it: it, ri: ri, ti: ti, t: t }); });
    });
    let h = '<div class="twgrid-head"><span>共 <b>' + rows.length +
      '</b> 条隧道</span><em>本机端口 → 所属上游 → 远端服务</em></div><div class="twgrid">';
    rows.forEach(function (r) {
      const tkey = (r.it.name || '') + '|' + (r.t.tunnel_name || '');
      const st = tunnelStatus[tkey];
      let cls = 'idle', text = '未运行', tip = '后端未运行该隧道（保存后才会启动）';
      if (!r.t.bind_address) {
        cls = 'idle'; text = '未配置'; tip = '没有填写本地监听地址';
      } else if (st && st.status === 'listening') {
        cls = 'ok'; text = '监听中'; tip = st.bind + ' → ' + st.target;
      } else if (st && st.status === 'error') {
        cls = 'err'; text = '绑定失败'; tip = st.error || '端口绑定失败';
      }
      const kind = upstreamKind(r.it.target);
      h += '<div class="twcard' + (cls === 'err' ? ' is-err' : '') + '">' +
        '<div class="twc-h"><span class="twc-name" title="' + esc(r.t.tunnel_name || '') + '">' +
          esc(r.t.tunnel_name || '（未命名）') + '</span>' +
          '<span class="twc-lamp ' + cls + '" title="' + esc(tip) + '"><i></i>' + text + '</span></div>' +
        '<div class="twc-rows">' +
          '<div class="twc-r"><span>上游</span><b>' + esc(r.it.name || '—') + '</b>' +
            '<em class="kbadge ' + kind.cls + '">' + kind.label + '</em></div>' +
          '<div class="twc-r"><span>本地</span><code>' + esc(r.t.bind_address || '未配置') + '</code></div>' +
          '<div class="twc-r"><span>目标</span><code>' + esc(r.t.target || '—') + '</code></div>' +
        '</div>' +
        (cls === 'err' && st && st.error ? '<div class="twc-err" title="' + esc(st.error) + '">' + esc(st.error) + '</div>' : '') +
        '<div class="twc-a">' +
          '<button type="button" class="btn-mini" data-act="tw-edit" data-ri="' + r.ri + '" data-ti="' + r.ti + '">编辑</button>' +
          '<button type="button" class="btn-mini danger" data-act="tw-del" data-ri="' + r.ri + '" data-ti="' + r.ti + '">删除</button>' +
        '</div></div>';
    });
    h += '<button type="button" class="twcard twc-add" data-act="tw-new"><span>＋</span>新建隧道</button>';
    return h + '</div>';
  }

  /* ---- 弹窗 ---- */
  let modalCtx = null;

  function ensureModal() {
    let m = document.getElementById('pxyModal');
    if (m) return m;
    m = document.createElement('div');
    m.id = 'pxyModal';
    m.className = 'modal-mask';
    m.hidden = true;
    m.innerHTML =
      '<div class="modal" role="dialog" aria-modal="true">' +
        '<div class="m-head"><h3 id="mTitle"></h3>' +
          '<button type="button" class="m-x" data-mact="close" aria-label="关闭">×</button></div>' +
        '<div class="m-body" id="mBody"></div>' +
        '<div class="m-foot"><span class="m-msg" id="mMsg"></span>' +
          '<button type="button" class="btn-ghost" data-mact="close">取消</button>' +
          '<button type="button" class="btn-zone" data-mact="ok">确定</button></div>' +
      '</div>';
    document.body.appendChild(m);
    m.addEventListener('click', onModalClick);
    m.addEventListener('input', onModalInput);
    return m;
  }

  function mErr(t) {
    const e = document.getElementById('mMsg');
    if (e) { e.textContent = t; e.className = 'm-msg err'; }
  }

  function onModalInput(e) {
    const t = e.target;
    if (t && t.id === 'mTarget') {
      const ws = document.getElementById('mWs');
      if (ws) ws.hidden = !isWs(t.value);
    }
  }

  function closeModal() {
    const m = document.getElementById('pxyModal');
    if (m) m.hidden = true;
    modalCtx = null;
  }

  function onModalClick(e) {
    const b = e.target && e.target.closest ? e.target.closest('[data-mact]') : null;
    if (b) {
      if (b.dataset.mact === 'close') { closeModal(); return; }
      if (b.dataset.mact === 'ok') {
        if (!modalCtx) return;
        if (modalCtx.type === 'rule') commitRule(); else commitTunnel();
        return;
      }
    }
    if (e.target && e.target.id === 'pxyModal') closeModal();
  }

  function openRuleModal(ri) {
    ensureModal();
    const isNew = ri < 0;
    const src = isNew ? null : rulesState.items[ri];
    const it = src || {
      ind: rulesState.items.length ? rulesState.items[0].ind : rulesState.indent,
      name: '', target: '', domains: '', extra: [], raw: [], dirty: true, tunnels: []
    };
    const parts = splitExtra(it.extra);
    const dm = splitDomains(it.domains);
    modalCtx = { type: 'rule', ri: ri, it: it, parts: parts, isNew: isNew };
    document.getElementById('mTitle').textContent = isNew ? '新增规则' : '编辑规则';
    document.getElementById('mMsg').textContent = '';
    document.getElementById('mBody').innerHTML =
      '<label class="mf"><span>规则名</span><input id="mName" class="mono" value="' + esc(it.name || '') + '" placeholder="如 outer"></label>' +
      '<label class="mf"><span>上游地址 target<em>HTTP / SOCKS5 / WS / WSS / direct</em></span>' +
        '<input id="mTarget" class="mono" value="' + esc(it.target || '') + '" placeholder="wss://host/ws?token=xxx&proxy={domain}"></label>' +
      '<label class="mf"><span>匹配域 / 网段<em>一行一个，支持 *.example.com、CIDR、单 IP</em></span>' +
        '<textarea id="mDomains" class="mono" rows="8" placeholder="*.github.com&#10;10.0.0.0/8">' + esc(dm.join('\n')) + '</textarea></label>' +
      '<div id="mWs"' + (isWs(it.target) ? '' : ' hidden') + '>' +
        '<label class="mf"><span>请求头 headers<em>YAML 片段，缩进相对规则</em></span>' +
          '<textarea id="mHeaders" class="mono" rows="6" placeholder="headers:&#10;  - Host: example.com&#10;  - Upgrade: websocket">' + esc(parts.headers.join('\n')) + '</textarea></label>' +
        '<label class="mf"><span>ECH<em>wss-ech，留空即不启用</em></span>' +
          '<textarea id="mEch" class="mono" rows="3" placeholder="wss-ech:&#10;  enable: true">' + esc(parts.ech.join('\n')) + '</textarea></label>' +
      '</div>';
    document.getElementById('pxyModal').hidden = false;
    setTimeout(function () { const n = document.getElementById('mName'); if (n) n.focus(); }, 40);
  }

  function commitRule() {
    const it = modalCtx.it, parts = modalCtx.parts;
    const name = (document.getElementById('mName').value || '').trim();
    const target = (document.getElementById('mTarget').value || '').trim();
    const doms = String(document.getElementById('mDomains').value || '')
      .split('\n').map(function (x) { return x.trim(); }).filter(Boolean);
    if (!name) return mErr('规则名不能为空');
    if (!target) return mErr('上游地址不能为空');
    const dup = (rulesState.items || []).some(function (x) {
      return x !== it && String(x.name || '').trim() === name;
    });
    if (dup) return mErr('规则名重复：' + name);
    it.name = name;
    it.target = target;
    it.domains = doms.join(',');
    if (isWs(target)) {
      it.extra = parts.other.concat(
        blockLines(document.getElementById('mHeaders').value),
        blockLines(document.getElementById('mEch').value)
      );
    } else {
      it.extra = parts.other.concat(parts.headers, parts.ech);
    }
    it.dirty = true;
    if (modalCtx.isNew) rulesState.items.push(it);
    closeModal();
    syncRules();
    renderForm();
  }

  function openTunnelModal(ri, ti) {
    const items = rulesState.items || [];
    if (!items.length) {
      setMsg('请先新增一条上游代理规则，隧道必须挂在规则下', false);
      return;
    }
    ensureModal();
    const isNew = ri < 0;
    const ruleIdx = isNew ? 0 : ri;
    const t = isNew
      ? { tunnel_name: '', name: '', target: '', bind_address: nextLocalPort() }
      : items[ruleIdx].tunnels[ti];
    modalCtx = { type: 'tw', ri: ruleIdx, ti: ti, isNew: isNew };
    document.getElementById('mTitle').textContent = isNew ? '新建隧道' : '编辑隧道';
    document.getElementById('mMsg').textContent = '';
    let opts = '';
    items.forEach(function (x, i) {
      const kd = upstreamKind(x.target);
      opts += '<option value="' + i + '"' + (i === ruleIdx ? ' selected' : '') + '>' +
        esc(x.name || ('规则 #' + (i + 1))) + ' · ' + kd.label + '</option>';
    });
    document.getElementById('mBody').innerHTML =
      '<label class="mf"><span>上游代理<em>经哪条规则的上游转发</em></span><select id="mRule"' +
        (isNew ? '' : ' disabled') + '>' + opts + '</select></label>' +
      '<label class="mf"><span>目标地址 target<em>远程服务的 host:port，如 10.0.0.6:5432</em></span>' +
        '<input id="mTwTarget" class="mono" value="' + esc(t.target || '') + '" placeholder="10.0.0.6:5432"></label>' +
      '<label class="mf"><span>本地端口 bind_address<em>本机连这个地址就转发到目标</em></span>' +
        '<input id="mTwBind" class="mono" value="' + esc(t.bind_address || '') + '" placeholder="127.0.0.1:15432"></label>' +
      '<label class="mf"><span>隧道标识 tunnel_name<em>留空按目标自动生成</em></span>' +
        '<input id="mTwName" class="mono" value="' + esc(t.tunnel_name || '') + '" placeholder="自动"></label>' +
      '<p class="m-tip">保存时会自动把目标主机补进该上游的匹配域（已覆盖则不重复）。绑定 0.0.0.0 会把端口暴露到局域网。</p>';
    document.getElementById('pxyModal').hidden = false;
    setTimeout(function () { const n = document.getElementById('mTwTarget'); if (n) n.focus(); }, 40);
  }

  function commitTunnel() {
    const items = rulesState.items || [];
    const isNew = modalCtx.isNew;
    const ri = isNew ? Number(document.getElementById('mRule').value || 0) : modalCtx.ri;
    const rule = items[ri];
    if (!rule) return mErr('所属上游代理不存在');
    const tg = (document.getElementById('mTwTarget').value || '').trim();
    const ba = (document.getElementById('mTwBind').value || '').trim();
    if (!tg) return mErr('目标地址不能为空');
    if (!/^[^\s:]+:\d+$/.test(tg)) return mErr('目标地址需形如 10.0.0.6:5432');
    if (!ba) return mErr('本地监听地址必填');
    if (!/^[^\s:]+:\d+$/.test(ba)) return mErr('本地监听地址需形如 127.0.0.1:15432');
    rule.tunnels = rule.tunnels || [];
    const keep = isNew ? null : rule.tunnels[modalCtx.ti];
    const tn = (document.getElementById('mTwName').value || '').trim() ||
      autoTunnelName(tg, rule, isNew ? -1 : modalCtx.ti);
    const dup = rule.tunnels.some(function (x, i) {
      return (isNew || i !== modalCtx.ti) && String(x.tunnel_name || '').trim() === tn;
    });
    if (dup) return mErr('该代理下隧道标识重复：' + tn);
    if (isNew) {
      rule.tunnels.push({ tunnel_name: tn, name: tn, target: tg, bind_address: ba, type: 'tcp' });
    } else {
      keep.tunnel_name = tn;
      keep.name = keep.name || tn;
      keep.target = tg;
      keep.bind_address = ba;
      keep.type = 'tcp';
    }
    // 目标主机必须在所属上游的匹配域内，否则请求会被上游拒掉：自动补一条（去重）
    const host = hostOf(tg);
    let added = '';
    const doms = splitDomains(rule.domains);
    if (host && !domainCovers(doms, host)) {
      doms.push(host);
      rule.domains = doms.join(',');
      added = host;
    }
    rule.dirty = true;
    closeModal();
    syncRules();
    renderForm();
    if (added) setMsg('已把 ' + added + ' 补进「' + rule.name + '」的匹配域，正在保存…', true);
    saveZone('upstream');
  }

  function onRuleClick(e) {
    const b = e.target && e.target.closest ? e.target.closest('[data-act]') : null;
    if (!b) return;
    const act = b.dataset.act;
    if (act === 'rule-new') { e.preventDefault(); openRuleModal(-1); return; }
    if (act === 'rule-edit') { e.preventDefault(); openRuleModal(Number(b.dataset.ri)); return; }
    if (act === 'rule-del') {
      e.preventDefault();
      const i = Number(b.dataset.ri);
      const name = (rulesState.items[i] || {}).name || '#' + (i + 1);
      if (!confirm('删除规则「' + name + '」？其下隧道会一并移除。')) return;
      rulesState.items.splice(i, 1);
      syncRules();
      renderForm();
      return;
    }
    if (act === 'tw-new') { e.preventDefault(); openTunnelModal(-1, -1); return; }
    if (act === 'tw-edit') { e.preventDefault(); openTunnelModal(Number(b.dataset.ri), Number(b.dataset.ti)); return; }
    if (act === 'tw-del') {
      e.preventDefault();
      const ri = Number(b.dataset.ri), ti = Number(b.dataset.ti);
      const it = rulesState.items[ri];
      if (!it || !it.tunnels || !it.tunnels[ti]) return;
      const nm = it.tunnels[ti].tunnel_name || it.tunnels[ti].name || ('#' + (ti + 1));
      if (!confirm('删除隧道「' + nm + '」？')) return;
      it.tunnels.splice(ti, 1);
      it.dirty = true;
      syncRules();
      renderForm();
      return;
    }
  }

  function renderForm() {
    const map = yamlScan(yamlText);
    const rs = parseRules(yamlText);
    rulesState.start = rs.start; rulesState.end = rs.end;
    rulesState.indent = rs.indent; rulesState.inline = rs.inline;
    rulesState.items = rs.items;
    let html = '';
    ZONES.forEach(function (z) {
      html += '<section class="zone"><div class="zone-head"><h3>' + esc(z.title) +
        '</h3><span class="zone-badge ' + z.badgeClass + '">' + esc(z.badge) + '</span></div>' +
        '<p class="zone-desc">' + esc(z.desc) + '</p>';
      if (z.tables) {
        html += '<h4 class="subhead">规则表<em>config.rules</em></h4>' + rulesTable();
        html += '<h4 class="subhead">端口隧道<em>rules[].tunnels</em></h4>' + tunnelsTable();
      }
      if (z.fields && z.fields.length) {
        html += '<div class="fgrid">';
        z.fields.forEach(function (f) { html += fieldInput(f, null, map); });
        html += '</div>';
      }
      (z.subs || []).forEach(function (sb) {
        html += '<h4 class="subhead">' + esc(sb.title) + '<em>' + esc(sb.note || '') + '</em></h4>' +
          '<div class="fgrid">';
        sb.fields.forEach(function (f) { html += fieldInput(f, null, map); });
        html += '</div>';
      });
      html += '<div class="zone-foot"><span class="zone-msg" id="zmsg_' + z.id + '"></span>' +
        '<button class="btn-zone" data-zone="' + z.id + '">保存' + esc(z.title) + '</button></div></section>';
    });
    formBody.innerHTML = html;

    // 只读区块提示
    const counts = [];
    const lines = yamlText.split('\n');
    let cur = '';
    const seen = Object.create(null);
    lines.forEach(function (ln) {
      const m = /^([A-Za-z_][A-Za-z0-9_]*):/.exec(ln);
      if (m) cur = m[1];
      if (/^\s*-\s+name:/.test(ln) && cur) seen[cur] = (seen[cur] || 0) + 1;
    });
    if (seen.users) counts.push('用户 ' + seen.users + ' 个');
    if (seen.dns_domains) counts.push('域名分组 ' + seen.dns_domains + ' 个');
    document.getElementById('readonlyHint').innerHTML = counts.length
      ? '用户与域名分组这类列表结构不在表单里编辑，请切到 YAML 视图修改。'
      : '';
  }

  function applyChange(k, type, val, undef) {
    const next = undef ? yamlInsert(yamlText, k, type, val) : yamlSet(yamlText, k, type, val);
    if (next === null) {
      setMsg('该字段是列表或 flow 写法，请在 YAML 视图修改', false);
      return false;
    }
    yamlText = next;
    ta.value = yamlText;
    markDirty(true);
    setMsg('', true);
    if (undef) renderForm();
    return true;
  }

  formBody.addEventListener('click', onRuleClick);

  formBody.addEventListener('click', function (e) {
    const b = e.target.closest ? e.target.closest('.btn-zone') : null;
    if (b) saveZone(b.dataset.zone, b);
  });

  formBody.addEventListener('change', function (e) {
    const t = e.target;
    if (!t.dataset || !t.dataset.k) return;
    const k = t.dataset.k;
    const type = t.dataset.type;
    const undef = t.closest('.frow') && t.closest('.frow').classList.contains('undef');
    let val;
    if (type === 'bool') val = t.checked;
    else if (type === 'num') val = t.value === '' ? 0 : Number(t.value);
    else val = t.value;
    applyChange(k, type, val, undef);
  });

  async function load() {
    ta.value = '加载中…';
    try {
      const d = await api('api/config');
      yamlText = d.yaml || '';
      ta.value = yamlText;
      try {
        const ts = await api('api/tunnels');
        tunnelStatus = {};
        (Array.isArray(ts) ? ts : []).forEach(function (x) { tunnelStatus[x.key] = x; });
      } catch (e) { tunnelStatus = {}; }
      renderForm();
      markDirty(false);
      setMsg('', true);
    } catch (e) {
      yamlText = '';
      ta.value = '';
      setMsg('读取失败：' + e.message, false);
    }
  }

  function zoneTip(id, text, cls) {
    const el = document.getElementById('zmsg_' + id);
    if (!el) return;
    el.textContent = text;
    el.className = 'zone-msg' + (cls ? ' ' + cls : '');
  }

  async function saveZone(id, btn) {
    const z = ZONES.find(function (x) { return x.id === id; });
    if (!z) return;
    if (btn) btn.disabled = true;
    zoneTip(id, '校验中…', '');
    try {
      const d = await api('api/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ yaml: yamlText })
      });
      if (d.ok) {
        let text, cls;
        if (d.restart_required) {
          text = '已保存，含启动期字段，需重启进程后生效';
          cls = 'warn';
        } else {
          text = '已保存，已立即生效';
          cls = 'ok';
        }
        markDirty(false);
        await load();
        markDirty(false);
        zoneTip(id, text, cls);
      } else {
        zoneTip(id, d.error || '保存失败', 'err');
      }
    } catch (e) {
      zoneTip(id, '保存失败：' + e.message, 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function save() {
    btnSave.disabled = true;
    setMsg('校验中…', true);
    try {
      const d = await api('api/config', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ yaml: yamlText })
      });
      if (d.ok) {
        setMsg('已保存' + (d.restart_required ? '，部分字段需重启进程生效' : '，已立即生效'), true);
        markDirty(false);
        await load();
        markDirty(false);
      } else {
        setMsg(d.error || '保存失败', false);
      }
    } catch (e) {
      setMsg('保存失败：' + e.message, false);
    } finally {
      btnSave.disabled = false;
    }
  }

  // 视图切换
  document.querySelectorAll('.subtab').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('.subtab').forEach(function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      const v = btn.dataset.view;
      document.getElementById('paneForm').hidden = v !== 'form';
      document.getElementById('paneYaml').hidden = v !== 'yaml';
      document.getElementById('btnSave').hidden = v !== 'yaml';
      if (v === 'form') {
        // 从 YAML 切回：以文本为准重新解析
        yamlText = ta.value;
        renderForm();
      } else {
        ta.value = yamlText;
      }
    });
  });

  ta.addEventListener('input', function () { yamlText = ta.value; markDirty(true); });
  ta.addEventListener('keydown', function (e) {
    if ((e.ctrlKey || e.metaKey) && e.key === 's') { e.preventDefault(); save(); }
  });
  btnSave.addEventListener('click', save);
  document.getElementById('btnReload').addEventListener('click', function () {
    if (dirty && !confirm('有未保存的修改，确定重新加载？')) return;
    load();
  });

  load();
}

/* ---------------- 统计 ---------------- */
function initStats() {
  async function load() {
    const el = (id) => document.getElementById(id);
    try {
      const [s, o] = await Promise.all([api('api/stats'), api('api/overview')]);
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
      const d = await api('api/logs?' + params.toString());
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

/* ---------------- 侧边栏 ---------------- */
function applyNav() {
  document.querySelectorAll('[data-nav]').forEach(function (a) {
    var k = a.getAttribute('data-nav');
    a.setAttribute('href', k === 'home' ? (UI_ROOT || '/') : UI_ROOT + '/' + k);
  });
}

/* healthz / metrics 是独立端点，路径可配，从配置里读；读不到就用默认 */
async function applyEndpoints() {
  var ha = document.querySelector('[data-ep="healthz"]');
  var ma = document.querySelector('[data-ep="metrics"]');
  if (!ha && !ma) return;
  try {
    var d = await api('api/config');
    var m = yamlScan(d.yaml || '');
    var h = m['proxy_server.healthz_path'];
    var t = m['proxy_server.metrics_path'];
    if (ha && h && !h.parent && h.value) ha.setAttribute('href', h.value);
    if (ma && t && !t.parent && t.value) ma.setAttribute('href', t.value);
  } catch (e) { /* 非管理员或无权限时保留默认路径 */ }
}

/* ---------------- 分发 ---------------- */
(function () {
  applyNav();
  applyEndpoints();
  const page = document.body.getAttribute('data-page');
  if (page === 'overview') initOverview();
  else if (page === 'config') initConfig();
  else if (page === 'stats') initStats();
  else if (page === 'logs') initLogs();
})();
