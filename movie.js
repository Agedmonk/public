/**
 * Cloudflare Worker - 动态 JSON 路由管理面板
 * KV 绑定名称: KV
 * 环境变量名: ADMIN (可选)
 */

const KV_KEYS = {
  ROUTES: 'SYS_ROUTES_CONFIG',
  PASSWORD: 'SYS_ADMIN_PASSWORD',
  BACKUP: 'SYS_ROUTES_BACKUP',
};

const DEFAULT_PASSWORD = 'NicholasLai';
const SESSION_COOKIE_NAME = 'cf_route_auth';

// 生成简单的 Token (基于密码哈希，改密后旧会话自动失效)
async function getAuthToken(password) {
  const enc = new TextEncoder();
  const data = enc.encode(`auth_salt_2026_${password}`);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hashBuffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

// 获取当前生效密码 (KV -> ENV -> 默认)
async function getEffectivePassword(env) {
  const kvPass = await env.KV.get(KV_KEYS.PASSWORD);
  if (kvPass && kvPass.trim() !== '') return kvPass.trim();
  if (env.ADMIN && env.ADMIN.trim() !== '') return env.ADMIN.trim();
  return DEFAULT_PASSWORD;
}

// 鉴权检查
async function isAuthenticated(request, env) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const match = cookieHeader.match(new RegExp(`(?:^|;\\s*)${SESSION_COOKIE_NAME}=([^;]+)`));
  if (!match) return false;
  const currentPass = await getEffectivePassword(env);
  const expectedToken = await getAuthToken(currentPass);
  return match[1] === expectedToken;
}

// 读取路由列表
async function getRoutes(env) {
  const data = await env.KV.get(KV_KEYS.ROUTES);
  if (!data) return [];
  try {
    const parsed = JSON.parse(data);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // 检查 KV 是否已绑定
    if (!env.KV) {
      return new Response('错误：请先在 Worker 设置中绑定变量名为 "KV" 的 KV 命名空间。', {
        status: 500,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }

    // ---------------------------------------------------------
    // 1. 页面路由: / 或 /login
    // ---------------------------------------------------------
    if ((path === '/' || path === '/login') && method === 'GET') {
      if (await isAuthenticated(request, env)) {
        return Response.redirect(`${url.origin}/dashboard`, 302);
      }
      return htmlResponse(renderLoginPage());
    }

    // ---------------------------------------------------------
    // 2. API: 登录 & 登出
    // ---------------------------------------------------------
    if (path === '/api/login' && method === 'POST') {
      const body = await request.json().catch(() => ({}));
      const effectivePass = await getEffectivePassword(env);
      if (body.password === effectivePass) {
        const token = await getAuthToken(effectivePass);
        return jsonResponse({ ok: true }, 200, {
          'Set-Cookie': `${SESSION_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`,
        });
      }
      return jsonResponse({ ok: false, error: '密码错误' }, 401);
    }

    if (path === '/api/logout' && method === 'POST') {
      return jsonResponse({ ok: true }, 200, {
        'Set-Cookie': `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`,
      });
    }

    // ---------------------------------------------------------
    // 3. 页面路由: /dashboard (主页面)
    // ---------------------------------------------------------
    if (path === '/dashboard' && method === 'GET') {
      if (!(await isAuthenticated(request, env))) {
        return Response.redirect(`${url.origin}/login`, 302);
      }
      return htmlResponse(renderDashboardPage());
    }

    // ---------------------------------------------------------
    // 4. 页面路由: /manage (设置页面)
    // ---------------------------------------------------------
    if (path === '/manage' && method === 'GET') {
      if (!(await isAuthenticated(request, env))) {
        return Response.redirect(`${url.origin}/login`, 302);
      }
      return htmlResponse(renderManagePage());
    }

    // ---------------------------------------------------------
    // 5. 受保护的 API 接口
    // ---------------------------------------------------------
    if (path.startsWith('/api/')) {
      if (!(await isAuthenticated(request, env))) {
        return jsonResponse({ ok: false, error: '未登录或会话已失效' }, 401);
      }

      // 获取所有路由配置
      if (path === '/api/routes' && method === 'GET') {
        const routes = await getRoutes(env);
        return jsonResponse({ ok: true, routes });
      }

      // 保存所有路由配置 (CRUD、排序、显示、启用)
      if (path === '/api/routes' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        if (!Array.isArray(body.routes)) {
          return jsonResponse({ ok: false, error: '数据格式无效' }, 400);
        }
        // 清理路由名称前后的斜杠
        const cleaned = body.routes.map((r, idx) => ({
          id: r.id || crypto.randomUUID(),
          path: String(r.path || '').trim().replace(/^\/+|\/+$/g, ''),
          title: String(r.title || '').trim(),
          visible: Boolean(r.visible),
          enabled: Boolean(r.enabled),
          content: String(r.content ?? ''),
          order: idx,
        }));
        await env.KV.put(KV_KEYS.ROUTES, JSON.stringify(cleaned));
        return jsonResponse({ ok: true, routes: cleaned });
      }

      // 快捷切换单个路由启用状态 (Dashboard用)
      if (path === '/api/routes/toggle' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const routes = await getRoutes(env);
        const target = routes.find(r => r.id === body.id);
        if (!target) return jsonResponse({ ok: false, error: '未找到该路由' }, 404);
        target.enabled = Boolean(body.enabled);
        await env.KV.put(KV_KEYS.ROUTES, JSON.stringify(routes));
        return jsonResponse({ ok: true, route: target });
      }

      // 备份当前全部设置到 KV
      if (path === '/api/backup' && method === 'POST') {
        const routes = await getRoutes(env);
        const payload = {
          backupAt: new Date().toISOString(),
          routes,
        };
        await env.KV.put(KV_KEYS.BACKUP, JSON.stringify(payload));
        return jsonResponse({ ok: true, backupAt: payload.backupAt, count: routes.length });
      }

      // 从 KV 备份恢复
      if (path === '/api/restore' && method === 'POST') {
        const backupRaw = await env.KV.get(KV_KEYS.BACKUP);
        if (!backupRaw) {
          return jsonResponse({ ok: false, error: 'KV 中暂无备份记录' }, 404);
        }
        const backup = JSON.parse(backupRaw);
        const routes = Array.isArray(backup.routes) ? backup.routes : [];
        await env.KV.put(KV_KEYS.ROUTES, JSON.stringify(routes));
        return jsonResponse({ ok: true, routes, backupAt: backup.backupAt });
      }

      // 获取备份元信息
      if (path === '/api/backup-info' && method === 'GET') {
        const backupRaw = await env.KV.get(KV_KEYS.BACKUP);
        if (!backupRaw) return jsonResponse({ ok: true, exists: false });
        try {
          const backup = JSON.parse(backupRaw);
          return jsonResponse({
            ok: true,
            exists: true,
            backupAt: backup.backupAt,
            count: Array.isArray(backup.routes) ? backup.routes.length : 0,
          });
        } catch {
          return jsonResponse({ ok: true, exists: false });
        }
      }

      // 修改密码 (写入 KV，优先级最高)
      if (path === '/api/password' && method === 'POST') {
        const body = await request.json().catch(() => ({}));
        const newPass = String(body.newPassword || '').trim();
        if (newPass.length < 4) {
          return jsonResponse({ ok: false, error: '新密码长度至少为 4 位' }, 400);
        }
        await env.KV.put(KV_KEYS.PASSWORD, newPass);
        const newToken = await getAuthToken(newPass);
        return jsonResponse({ ok: true }, 200, {
          'Set-Cookie': `${SESSION_COOKIE_NAME}=${newToken}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800`,
        });
      }

      return jsonResponse({ ok: false, error: '未知接口' }, 404);
    }

    // ---------------------------------------------------------
    // 6. 动态自定义路由匹配: 例如访问 /aaa 返回对应内容
    // ---------------------------------------------------------
    const reqSlug = path.replace(/^\/+|\/+$/g, '');
    if (reqSlug && reqSlug !== 'favicon.ico') {
      const routes = await getRoutes(env);
      const matched = routes.find(r => r.path === reqSlug && r.enabled);
      if (matched) {
        return new Response(matched.content, {
          status: 200,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'Access-Control-Allow-Origin': '*',
            'Cache-Control': 'no-store',
          },
        });
      }
    }

    return new Response('404 Not Found', {
      status: 404,
      headers: { 'Content-Type': 'text/plain; charset=utf-8' },
    });
  },
};

// 辅助函数
function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...extraHeaders,
    },
  });
}

function htmlResponse(html, status = 200) {
  return new Response(html, {
    status,
    headers: {
      'Content-Type': 'text/html; charset=utf-8',
    },
  });
}

// =========================================================
// 公共样式 (Cloudflare 干净现代风格 + Pantone 配色)
// =========================================================
const COMMON_STYLE = `
  :root {
    --cf-orange: #f38020;
    --cf-orange-hover: #da6b10;
    --bg: #f6f7f9;
    --surface: #ffffff;
    --border: #e5e7eb;
    --text: #1d232a;
    --text-muted: #64748b;
    --accent: #0051c3;
    --danger: #dc2626;
    --success: #059669;
    --radius: 10px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .topbar {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    z-index: 20;
  }
  .topbar-inner {
    max-width: 1040px;
    margin: 0 auto;
    padding: 0 20px;
    height: 60px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 700;
    font-size: 16px;
    color: var(--text);
    text-decoration: none;
  }
  .brand-dot {
    width: 10px;
    height: 10px;
    border-radius: 50%;
    background: var(--cf-orange);
  }
  .nav-links {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .nav-link {
    text-decoration: none;
    color: var(--text-muted);
    font-size: 14px;
    font-weight: 500;
    padding: 6px 12px;
    border-radius: 6px;
    transition: all 0.15s;
  }
  .nav-link:hover, .nav-link.active {
    background: #f1f5f9;
    color: var(--text);
  }
  .container {
    max-width: 1040px;
    margin: 24px auto;
    padding: 0 20px 60px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px;
    margin-bottom: 16px;
    box-shadow: 0 1px 2px rgba(0,0,0,0.03);
  }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 8px 14px;
    font-size: 13px;
    font-weight: 500;
    border-radius: 6px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    cursor: pointer;
    transition: all 0.15s;
  }
  .btn:hover { background: #f8fafc; }
  .btn-primary {
    background: var(--cf-orange);
    border-color: var(--cf-orange);
    color: #fff;
  }
  .btn-primary:hover { background: var(--cf-orange-hover); }
  .btn-accent {
    background: var(--accent);
    border-color: var(--accent);
    color: #fff;
  }
  .btn-accent:hover { opacity: 0.92; }
  .btn-danger {
    color: var(--danger);
    border-color: #fecaca;
    background: #fef2f2;
  }
  .btn-danger:hover { background: #fee2e2; }
  .btn-sm { padding: 5px 10px; font-size: 12px; }
  input[type="text"], input[type="password"], textarea {
    width: 100%;
    padding: 8px 12px;
    border: 1px solid var(--border);
    border-radius: 6px;
    font-size: 14px;
    color: var(--text);
    background: #fff;
    outline: none;
    transition: border-color 0.15s;
  }
  input:focus, textarea:focus {
    border-color: var(--accent);
    box-shadow: 0 0 0 3px rgba(0,81,195,0.08);
  }
  textarea {
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 13px;
    resize: vertical;
  }
  .toast {
    position: fixed;
    right: 20px;
    bottom: 20px;
    background: #1e293b;
    color: #fff;
    padding: 10px 16px;
    border-radius: 8px;
    font-size: 13px;
    opacity: 0;
    transform: translateY(10px);
    transition: all 0.2s;
    pointer-events: none;
    z-index: 100;
  }
  .toast.show { opacity: 1; transform: translateY(0); }
  footer {
    text-align: center;
    font-size: 12px;
    color: var(--text-muted);
    margin-top: 40px;
  }
`;

// =========================================================
// 页面 1: 登录页 (/ 或 /login)
// =========================================================
function renderLoginPage() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>登录 - 路由控制台</title>
  <style>${COMMON_STYLE}
    .login-wrap {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .login-card {
      width: 100%;
      max-width: 380px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 32px;
      box-shadow: 0 4px 20px rgba(0,0,0,0.04);
    }
    .login-title {
      font-size: 20px;
      font-weight: 700;
      margin: 0 0 6px;
      display: flex;
      align-items: center;
      gap: 8px;
    }
    .login-sub {
      font-size: 13px;
      color: var(--text-muted);
      margin: 0 0 24px;
    }
    .err {
      color: var(--danger);
      font-size: 13px;
      margin-top: 10px;
      min-height: 18px;
    }
  </style>
</head>
<body>
  <div class="login-wrap">
    <form class="login-card" id="loginForm">
      <div class="login-title"><span class="brand-dot"></span>CF 路由控制台</div>
      <div class="login-sub">请输入管理密码以访问控制台</div>
      <input type="password" id="pwd" placeholder="管理密码" required autofocus />
      <div style="margin-top:16px;">
        <button type="submit" class="btn btn-primary" style="width:100%; padding:10px;">登录</button>
      </div>
      <div class="err" id="err"></div>
    </form>
  </div>
  <script>
    document.getElementById('loginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const err = document.getElementById('err');
      err.textContent = '';
      const password = document.getElementById('pwd').value;
      const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password }),
      });
      const data = await res.json();
      if (data.ok) {
        location.href = '/dashboard';
      } else {
        err.textContent = data.error || '登录失败';
      }
    });
  </script>
</body>
</html>`;
}

// =========================================================
// 页面 2: 主页面 (/dashboard)
// =========================================================
function renderDashboardPage() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>主页面 - CF 路由控制台</title>
  <style>${COMMON_STYLE}
    .route-item {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface);
      margin-bottom: 12px;
      overflow: hidden;
    }
    .route-header {
      padding: 14px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      cursor: pointer;
      user-select: none;
      transition: background 0.15s;
    }
    .route-header:hover { background: #f8fafc; }
    .route-left {
      display: flex;
      align-items: center;
      gap: 12px;
    }
    .route-path {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-weight: 600;
      font-size: 14px;
      color: var(--accent);
      background: #eff6ff;
      padding: 2px 8px;
      border-radius: 4px;
    }
    .route-title {
      font-size: 14px;
      color: var(--text);
      font-weight: 500;
    }
    .route-right {
      display: flex;
      align-items: center;
      gap: 14px;
    }
    .toggle-label {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 13px;
      color: var(--text-muted);
      cursor: pointer;
    }
    .route-body {
      display: none;
      border-top: 1px solid var(--border);
      background: #f8fafc;
      padding: 14px 16px;
    }
    .route-item.open .route-body { display: block; }
    .route-item.open .chevron { transform: rotate(90deg); }
    .chevron {
      display: inline-block;
      transition: transform 0.15s;
      color: var(--text-muted);
      font-size: 12px;
    }
    pre {
      margin: 0;
      background: #1e293b;
      color: #e2e8f0;
      padding: 12px 14px;
      border-radius: 6px;
      overflow-x: auto;
      font-size: 13px;
      line-height: 1.5;
    }
    .empty {
      text-align: center;
      padding: 40px 20px;
      color: var(--text-muted);
      font-size: 14px;
    }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="/dashboard"><span class="brand-dot"></span>CF 路由控制台</a>
      <div class="nav-links">
        <a class="nav-link active" href="/dashboard">主页面</a>
        <a class="nav-link" href="/manage">设置页面</a>
        <button class="btn btn-sm" id="logoutBtn">退出</button>
      </div>
    </div>
  </div>

  <div class="container">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:16px;">
      <h2 style="margin:0; font-size:18px;">已显示路由</h2>
      <span id="routeCount" style="font-size:13px; color:var(--text-muted);"></span>
    </div>
    <div id="routeList"></div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(() => t.classList.remove('show'), 2200);
    }

    function escapeHtml(str) {
      return String(str).replace(/[&<>"']/g, s => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[s]));
    }

    async function loadRoutes() {
      const res = await fetch('/api/routes');
      if (res.status === 401) { location.href = '/login'; return; }
      const data = await res.json();
      const visibleRoutes = (data.routes || []).filter(r => r.visible);
      document.getElementById('routeCount').textContent = \`共 \${visibleRoutes.length} 个显示中的路由\`;
      const container = document.getElementById('routeList');

      if (!visibleRoutes.length) {
        container.innerHTML = '<div class="card empty">暂无设置为“显示”的路由，请前往 <a href="/manage" style="color:var(--accent);">设置页面</a> 添加或勾选显示。</div>';
        return;
      }

      container.innerHTML = visibleRoutes.map(r => \`
        <div class="route-item" data-id="\${escapeHtml(r.id)}">
          <div class="route-header" onclick="toggleCard(event, '\${escapeHtml(r.id)}')">
            <div class="route-left">
              <span class="chevron">▶</span>
              <span class="route-path">/\${escapeHtml(r.path)}</span>
              \${r.title ? \`<span class="route-title">\${escapeHtml(r.title)}</span>\` : ''}
            </div>
            <div class="route-right" onclick="event.stopPropagation()">
              <a href="/\${encodeURIComponent(r.path)}" target="_blank" class="btn btn-sm" style="text-decoration:none;">访问</a>
              <label class="toggle-label">
                <input type="checkbox" \${r.enabled ? 'checked' : ''} onchange="toggleEnable('\${escapeHtml(r.id)}', this.checked)" />
                <span>\${r.enabled ? '已启用' : '已停用'}</span>
              </label>
            </div>
          </div>
          <div class="route-body">
            <pre>\${escapeHtml(r.content)}</pre>
          </div>
        </div>
      \`).join('');
    }

    function toggleCard(e, id) {
      const item = document.querySelector(\`.route-item[data-id="\${id}"]\`);
      if (item) item.classList.toggle('open');
    }

    async function toggleEnable(id, enabled) {
      const res = await fetch('/api/routes/toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ id, enabled }),
      });
      const data = await res.json();
      if (data.ok) {
        showToast(enabled ? '路由已启用并同步至 KV' : '路由已停用并同步至 KV');
        loadRoutes();
      } else {
        showToast(data.error || '更新失败');
      }
    }

    document.getElementById('logoutBtn').addEventListener('click', async () => {
      await fetch('/api/logout', { method: 'POST' });
      location.href = '/login';
    });

    loadRoutes();
  </script>
</body>
</html>`;
}

// =========================================================
// 页面 3: 设置页面 (/manage)
// =========================================================
function renderManagePage() {
  return `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>设置页面 - CF 路由控制台</title>
  <style>${COMMON_STYLE}
    .toolbar {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 16px;
    }
    .btn-group { display: flex; flex-wrap: wrap; gap: 8px; }
    .edit-card {
      border: 1px solid var(--border);
      border-radius: 8px;
      background: var(--surface);
      padding: 16px;
      margin-bottom: 12px;
    }
    .edit-row {
      display: grid;
      grid-template-columns: 180px 1fr auto;
      gap: 10px;
      align-items: center;
      margin-bottom: 10px;
    }
    @media (max-width: 720px) {
      .edit-row { grid-template-columns: 1fr; }
    }
    .checks {
      display: flex;
      align-items: center;
      gap: 12px;
      font-size: 13px;
      color: var(--text-muted);
    }
    .checks label { display: inline-flex; align-items: center; gap: 4px; cursor: pointer; }
    .section-title { font-size: 15px; font-weight: 600; margin: 0 0 12px; }
  </style>
</head>
<body>
  <div class="topbar">
    <div class="topbar-inner">
      <a class="brand" href="/dashboard"><span class="brand-dot"></span>CF 路由控制台</a>
      <div class="nav-links">
        <a class="nav-link" href="/dashboard">主页面</a>
        <a class="nav-link active" href="/manage">设置页面</a>
        <button class="btn btn-sm" id="logoutBtn">退出</button>
      </div>
    </div>
  </div>

  <div class="container">
    <!-- 工具栏 -->
    <div class="card">
      <div class="toolbar" style="margin-bottom:0;">
        <div class="btn-group">
          <button class="btn btn-accent" onclick="addRoute()">+ 新增路由</button>
          <button class="btn btn-primary" onclick="saveAll()">保存全部设置到 KV</button>
        </div>
        <div class="btn-group">
          <button class="btn" onclick="backupKV()">备份到 KV</button>
          <button class="btn" onclick="restoreKV()">从 KV 恢复</button>
          <button class="btn" onclick="exportJSON()">导出 JSON</button>
          <button class="btn" onclick="document.getElementById('importFile').click()">导入 JSON</button>
          <input type="file" id="importFile" accept=".json,application/json" style="display:none" onchange="importJSON(event)" />
        </div>
      </div>
      <div id="backupInfo" style="margin-top:10px; font-size:12px; color:var(--text-muted);"></div>
    </div>

    <!-- 路由编辑列表 -->
    <div id="editorList"></div>

    <!-- 修改密码 -->
    <div class="card" style="margin-top:24px;">
      <div class="section-title">修改登录密码（写入 KV，优先级高于 ENV 和默认密码）</div>
      <div style="display:flex; gap:10px; max-width:420px;">
        <input type="password" id="newPassword" placeholder="输入新密码 (至少 4 位)" />
        <button class="btn btn-primary" onclick="changePassword()" style="white-space:nowrap;">更新密码</button>
      </div>
    </div>
  </div>

  <div class="toast" id="toast"></div>

  <script>
    let routes = [];

    function showToast(msg) {
      const t = document.getElementById('toast');
      t.textContent = msg;
      t.classList.add('show');
      setTimeout(() => t.classList.remove('show'), 2500);
    }

    function escapeAttr(str) {
      return String(str ?? '').replace(/[&<>"']/g, s => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
      }[s]));
    }

    async function loadAll() {
      const res = await fetch('/api/routes');
      if (res.status === 401) { location.href = '/login'; return; }
      const data = await res.json();
      routes = data.routes || [];
      render();
      loadBackupInfo();
    }

    async function loadBackupInfo() {
      const res = await fetch('/api/backup-info');
      const data = await res.json();
      const el = document.getElementById('backupInfo');
      if (data.exists) {
        el.textContent = \`最近 KV 备份：\${new Date(data.backupAt).toLocaleString()}（共 \${data.count} 条路由）\`;
      } else {
        el.textContent = 'KV 中暂无备份记录。';
      }
    }

    function render() {
      const list = document.getElementById('editorList');
      if (!routes.length) {
        list.innerHTML = '<div class="card" style="text-align:center; color:var(--text-muted);">暂无路由，点击上方“+ 新增路由”开始配置。</div>';
        return;
      }
      list.innerHTML = routes.map((r, i) => \`
        <div class="edit-card">
          <div class="edit-row">
            <input type="text" placeholder="路由路径 (如 aaa)" value="\${escapeAttr(r.path)}" onchange="updateField(\${i}, 'path', this.value)" />
            <input type="text" placeholder="备注名称 (可选)" value="\${escapeAttr(r.title)}" onchange="updateField(\${i}, 'title', this.value)" />
            <div style="display:flex; gap:6px; align-items:center;">
              <button class="btn btn-sm" onclick="move(\${i}, -1)" \${i === 0 ? 'disabled' : ''} title="上移">↑</button>
              <button class="btn btn-sm" onclick="move(\${i}, 1)" \${i === routes.length - 1 ? 'disabled' : ''} title="下移">↓</button>
              <button class="btn btn-sm btn-danger" onclick="removeRoute(\${i})">删除</button>
            </div>
          </div>
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
            <span style="font-size:12px; color:var(--text-muted);">访问地址: <code>/\${escapeAttr(r.path || '...')}</code></span>
            <div class="checks">
              <label><input type="checkbox" \${r.visible ? 'checked' : ''} onchange="updateField(\${i}, 'visible', this.checked)" /> 在主页面显示</label>
              <label><input type="checkbox" \${r.enabled ? 'checked' : ''} onchange="updateField(\${i}, 'enabled', this.checked)" /> 启用</label>
            </div>
          </div>
          <textarea rows="4" placeholder='返回内容，例如 {[a,b,c],[f,h,j]}' onchange="updateField(\${i}, 'content', this.value)">\${escapeAttr(r.content)}</textarea>
        </div>
      \`).join('');
    }

    function updateField(idx, key, val) {
      routes[idx][key] = val;
      if (key === 'path') render();
    }

    function addRoute() {
      routes.push({
        id: crypto.randomUUID(),
        path: 'new-route',
        title: '',
        visible: true,
        enabled: true,
        content: '{}',
      });
      render();
    }

    function removeRoute(idx) {
      if (!confirm('确定删除该路由吗？（点击“保存全部设置到 KV”后生效）')) return;
      routes.splice(idx, 1);
      render();
    }

    function move(idx, dir) {
      const target = idx + dir;
      if (target < 0 || target >= routes.length) return;
      [routes[idx], routes[target]] = [routes[target], routes[idx]];
      render();
    }

    async function saveAll() {
      const res = await fetch('/api/routes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ routes }),
      });
      const data = await res.json();
      if (data.ok) {
        routes = data.routes;
        render();
        showToast('已成功保存到 KV');
      } else {
        showToast(data.error || '保存失败');
      }
    }

    async function backupKV() {
      const res = await fetch('/api/backup', { method: 'POST' });
      const data = await res.json();
      if (data.ok) {
        showToast(\`备份成功（\${data.count} 条路由）\`);
        loadBackupInfo();
      } else {
        showToast(data.error || '备份失败');
      }
    }

    async function restoreKV() {
      if (!confirm('确定从 KV 备份恢复？当前未保存的修改将被覆盖。')) return;
      const res = await fetch('/api/restore', { method: 'POST' });
      const data = await res.json();
      if (data.ok) {
        routes = data.routes || [];
        render();
        showToast('已从 KV 备份恢复');
      } else {
        showToast(data.error || '恢复失败');
      }
    }

    function exportJSON() {
      const blob = new Blob([JSON.stringify({ exportedAt: new Date().toISOString(), routes }, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = \`cf-routes-backup-\${new Date().toISOString().slice(0,10)}.json\`;
      a.click();
      URL.revokeObjectURL(a.href);
    }

    function importJSON(e) {
      const file = e.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        try {
          const parsed = JSON.parse(reader.result);
          const imported = Array.isArray(parsed) ? parsed : parsed.routes;
          if (!Array.isArray(imported)) throw new Error('格式错误');
          routes = imported;
          render();
          showToast('导入成功，请点击“保存全部设置到 KV”生效');
        } catch {
          showToast('JSON 文件格式无效');
        }
      };
      reader.readAsText(file);
      e.target.value = '';
    }

    async function changePassword() {
      const newPassword = document.getElementById('newPassword').value.trim();
      if (newPassword.length < 4) {
        showToast('密码至少需要 4 位');
        return;
      }
      const res = await fetch('/api/password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ newPassword }),
      });
      const data = await res.json();
      if (data.ok) {
        document.getElementById('newPassword').value = '';
        showToast('密码已更新并存入 KV');
      } else {
        showToast(data.error || '修改失败');
      }
    }

    document.getElementById('logoutBtn').addEventListener('click', async () => {
      await fetch('/api/logout', { method: 'POST' });
      location.href = '/login';
    });

    loadAll();
  </script>
</body>
</html>`;
}
