// ============================================================
// VPN Panel - Cloudflare Worker
// کانفیگ‌ساز VPN روی Cloudflare Workers + KV
// ============================================================

const PANEL_VERSION = "2.0.0";

// ============================================================
// ROUTING
// ============================================================
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    // CORS headers
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders });
    }

    // API Routes
    if (path.startsWith("/api/")) {
      return handleAPI(request, env, path, corsHeaders);
    }

    // Sub routes (subscription links)
    if (path.startsWith("/sub/")) {
      return handleSubscription(request, env, path);
    }

    // Panel UI
    return handlePanel(request, env, path);
  },
};

// ============================================================
// API HANDLER
// ============================================================
async function handleAPI(request, env, path, corsHeaders) {
  const respond = (data, status = 200) =>
    new Response(JSON.stringify(data), {
      status,
      headers: { ...corsHeaders, "Content-Type": "application/json" },
    });

  // ---- Setup (first run) ----
  if (path === "/api/setup" && request.method === "POST") {
    const existing = await env.VPN_KV.get("admin_password");
    if (existing) return respond({ error: "Already configured" }, 403);
    const { password } = await request.json();
    if (!password || password.length < 6)
      return respond({ error: "Password too short (min 6 chars)" }, 400);
    const hash = await hashPassword(password);
    await env.VPN_KV.put("admin_password", hash);
    await env.VPN_KV.put("configs_counter", "0");
    await env.VPN_KV.put("settings", JSON.stringify({
      domain: new URL(request.url).hostname,
      tgBotToken: "",
      tgAdminId: "",
      defaultExpireDays: 30,
      defaultTrafficGB: 50,
      siteName: "VPN Panel",
    }));
    return respond({ success: true, message: "Setup complete" });
  }

  // ---- Check setup status ----
  if (path === "/api/status" && request.method === "GET") {
    const pw = await env.VPN_KV.get("admin_password");
    return respond({ configured: !!pw });
  }

  // ---- Login ----
  if (path === "/api/login" && request.method === "POST") {
    const { password } = await request.json();
    const storedHash = await env.VPN_KV.get("admin_password");
    if (!storedHash) return respond({ error: "Not configured" }, 403);
    const valid = await verifyPassword(password, storedHash);
    if (!valid) return respond({ error: "Wrong password" }, 401);
    const token = await generateToken(password + Date.now());
    const expiry = Date.now() + 24 * 60 * 60 * 1000; // 24h
    await env.VPN_KV.put("session_" + token, "1", { expirationTtl: 86400 });
    return respond({ success: true, token, expiry });
  }

  // ---- Auth check for protected routes ----
  const token = request.headers.get("Authorization")?.replace("Bearer ", "");
  if (!token) return respond({ error: "Unauthorized" }, 401);
  const sessionValid = await env.VPN_KV.get("session_" + token);
  if (!sessionValid) return respond({ error: "Session expired" }, 401);

  // ---- Change password ----
  if (path === "/api/change-password" && request.method === "POST") {
    const { oldPassword, newPassword } = await request.json();
    const storedHash = await env.VPN_KV.get("admin_password");
    const valid = await verifyPassword(oldPassword, storedHash);
    if (!valid) return respond({ error: "Current password is wrong" }, 401);
    if (newPassword.length < 6) return respond({ error: "New password too short" }, 400);
    const newHash = await hashPassword(newPassword);
    await env.VPN_KV.put("admin_password", newHash);
    return respond({ success: true });
  }

  // ---- Settings ----
  if (path === "/api/settings" && request.method === "GET") {
    const s = await env.VPN_KV.get("settings");
    return respond(JSON.parse(s || "{}"));
  }
  if (path === "/api/settings" && request.method === "POST") {
    const body = await request.json();
    const existing = JSON.parse(await env.VPN_KV.get("settings") || "{}");
    await env.VPN_KV.put("settings", JSON.stringify({ ...existing, ...body }));
    return respond({ success: true });
  }

  // ---- Stats ----
  if (path === "/api/stats" && request.method === "GET") {
    const all = await listAllConfigs(env);
    const active = all.filter(c => c.enabled && new Date(c.expireDate) > new Date());
    const expired = all.filter(c => new Date(c.expireDate) <= new Date());
    return respond({
      total: all.length,
      active: active.length,
      expired: expired.length,
      disabled: all.filter(c => !c.enabled).length,
    });
  }

  // ---- List configs ----
  if (path === "/api/configs" && request.method === "GET") {
    const url = new URL(request.url);
    const search = url.searchParams.get("search") || "";
    const protocol = url.searchParams.get("protocol") || "";
    let configs = await listAllConfigs(env);
    if (search) configs = configs.filter(c =>
      c.name.toLowerCase().includes(search.toLowerCase()) ||
      c.uuid?.toLowerCase().includes(search.toLowerCase())
    );
    if (protocol) configs = configs.filter(c => c.protocol === protocol);
    return respond(configs);
  }

  // ---- Create config ----
  if (path === "/api/configs" && request.method === "POST") {
    const body = await request.json();
    const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
    const counter = parseInt(await env.VPN_KV.get("configs_counter") || "0") + 1;
    await env.VPN_KV.put("configs_counter", counter.toString());

    const config = await createConfig(body, settings, counter);
    await env.VPN_KV.put("config_" + config.id, JSON.stringify(config));
    return respond({ success: true, config });
  }

  // ---- Get single config ----
  if (path.match(/^\/api\/configs\/[^/]+$/) && request.method === "GET") {
    const id = path.split("/").pop();
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) return respond({ error: "Not found" }, 404);
    return respond(JSON.parse(raw));
  }

  // ---- Update config ----
  if (path.match(/^\/api\/configs\/[^/]+$/) && request.method === "PUT") {
    const id = path.split("/").pop();
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) return respond({ error: "Not found" }, 404);
    const existing = JSON.parse(raw);
    const body = await request.json();
    const updated = { ...existing, ...body, id: existing.id, updatedAt: new Date().toISOString() };
    await env.VPN_KV.put("config_" + id, JSON.stringify(updated));
    return respond({ success: true, config: updated });
  }

  // ---- Delete config ----
  if (path.match(/^\/api\/configs\/[^/]+$/) && request.method === "DELETE") {
    const id = path.split("/").pop();
    await env.VPN_KV.delete("config_" + id);
    return respond({ success: true });
  }

  // ---- Toggle config ----
  if (path.match(/^\/api\/configs\/[^/]+\/toggle$/) && request.method === "POST") {
    const id = path.split("/")[3];
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) return respond({ error: "Not found" }, 404);
    const config = JSON.parse(raw);
    config.enabled = !config.enabled;
    config.updatedAt = new Date().toISOString();
    await env.VPN_KV.put("config_" + id, JSON.stringify(config));
    return respond({ success: true, enabled: config.enabled });
  }

  // ---- Get config link ----
  if (path.match(/^\/api\/configs\/[^/]+\/link$/) && request.method === "GET") {
    const id = path.split("/")[3];
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) return respond({ error: "Not found" }, 404);
    const config = JSON.parse(raw);
    const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
    const link = generateConfigLink(config, settings.domain || "your-domain.workers.dev");
    const subLink = `https://${settings.domain || "your-domain.workers.dev"}/sub/${config.id}`;
    return respond({ link, subLink, config });
  }

  // ---- Bulk create ----
  if (path === "/api/configs/bulk" && request.method === "POST") {
    const { count, protocol, ...rest } = await request.json();
    const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
    const created = [];
    for (let i = 0; i < Math.min(count || 1, 20); i++) {
      const counter = parseInt(await env.VPN_KV.get("configs_counter") || "0") + 1;
      await env.VPN_KV.put("configs_counter", counter.toString());
      const config = await createConfig({ ...rest, protocol, name: `${rest.name || protocol}-${counter}` }, settings, counter);
      await env.VPN_KV.put("config_" + config.id, JSON.stringify(config));
      created.push(config);
    }
    return respond({ success: true, configs: created });
  }

  // ---- Logout ----
  if (path === "/api/logout" && request.method === "POST") {
    await env.VPN_KV.delete("session_" + token);
    return respond({ success: true });
  }

  return respond({ error: "Not found" }, 404);
}

// ============================================================
// SUBSCRIPTION HANDLER
// ============================================================
async function handleSubscription(request, env, path) {
  const id = path.replace("/sub/", "");
  const raw = await env.VPN_KV.get("config_" + id);
  if (!raw) return new Response("Not Found", { status: 404 });
  const config = JSON.parse(raw);
  if (!config.enabled) return new Response("Config Disabled", { status: 403 });
  const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
  const domain = settings.domain || new URL(request.url).hostname;
  const link = generateConfigLink(config, domain);
  const b64 = btoa(link);
  return new Response(b64, {
    headers: {
      "Content-Type": "text/plain",
      "Profile-Update-Interval": "12",
      "Subscription-Userinfo": `upload=0; download=${config.usedTrafficBytes || 0}; total=${(config.trafficGB || 50) * 1024 * 1024 * 1024}; expire=${Math.floor(new Date(config.expireDate).getTime() / 1000)}`,
    },
  });
}

// ============================================================
// PANEL HTML
// ============================================================
async function handlePanel(request, env, path) {
  const html = getPanelHTML();
  return new Response(html, { headers: { "Content-Type": "text/html;charset=utf-8" } });
}

// ============================================================
// CONFIG CREATOR
// ============================================================
async function createConfig(body, settings, counter) {
  const id = generateID();
  const uuid = generateUUID();
  const now = new Date();
  const expireDate = new Date(now);
  expireDate.setDate(expireDate.getDate() + (body.expireDays || settings.defaultExpireDays || 30));

  const base = {
    id,
    uuid,
    name: body.name || `config-${counter}`,
    protocol: body.protocol || "vless",
    enabled: true,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    expireDate: expireDate.toISOString(),
    trafficGB: body.trafficGB || settings.defaultTrafficGB || 50,
    usedTrafficBytes: 0,
    note: body.note || "",
    email: body.email || `user${counter}@vpn.local`,
    counter,
  };

  const domain = settings.domain || "your-domain.workers.dev";

  switch (body.protocol) {
    case "vless":
      return {
        ...base,
        protocol: "vless",
        network: body.network || "ws",
        security: "tls",
        host: domain,
        path: body.path || "/vless",
        port: 443,
        flow: body.flow || "",
        encryption: "none",
      };
    case "vmess":
      return {
        ...base,
        protocol: "vmess",
        network: body.network || "ws",
        security: "tls",
        host: domain,
        path: body.path || "/vmess",
        port: 443,
        alterId: 0,
        encryption: "auto",
      };
    case "trojan":
      return {
        ...base,
        protocol: "trojan",
        network: body.network || "ws",
        security: "tls",
        host: domain,
        path: body.path || "/trojan",
        port: 443,
        password: uuid,
      };
    case "shadowsocks":
      return {
        ...base,
        protocol: "shadowsocks",
        method: body.method || "chacha20-ietf-poly1305",
        password: generatePassword(16),
        host: domain,
        port: body.port || 443,
        plugin: body.plugin || "",
      };
    case "hysteria2":
      return {
        ...base,
        protocol: "hysteria2",
        password: generatePassword(20),
        host: domain,
        port: body.port || 443,
        obfs: body.obfs || "salamander",
        obfsPassword: generatePassword(16),
        sni: domain,
      };
    case "tuic":
      return {
        ...base,
        protocol: "tuic",
        password: generatePassword(16),
        host: domain,
        port: body.port || 443,
        congestion: body.congestion || "bbr",
        udpRelayMode: "native",
        alpn: "h3",
        sni: domain,
      };
    default:
      return {
        ...base,
        protocol: "vless",
        network: "ws",
        security: "tls",
        host: domain,
        path: "/vless",
        port: 443,
        encryption: "none",
      };
  }
}

// ============================================================
// CONFIG LINK GENERATOR
// ============================================================
function generateConfigLink(config, domain) {
  switch (config.protocol) {
    case "vless": {
      const params = new URLSearchParams({
        type: config.network || "ws",
        security: config.security || "tls",
        host: config.host || domain,
        path: config.path || "/vless",
        sni: config.host || domain,
        fp: "chrome",
      });
      if (config.flow) params.set("flow", config.flow);
      return `vless://${config.uuid}@${domain}:${config.port || 443}?${params.toString()}#${encodeURIComponent(config.name)}`;
    }
    case "vmess": {
      const vmessObj = {
        v: "2",
        ps: config.name,
        add: domain,
        port: config.port || 443,
        id: config.uuid,
        aid: config.alterId || 0,
        scy: config.encryption || "auto",
        net: config.network || "ws",
        type: "none",
        host: config.host || domain,
        path: config.path || "/vmess",
        tls: config.security || "tls",
        sni: config.host || domain,
        alpn: "",
        fp: "chrome",
      };
      return `vmess://${btoa(JSON.stringify(vmessObj))}`;
    }
    case "trojan": {
      const params = new URLSearchParams({
        type: config.network || "ws",
        security: config.security || "tls",
        host: config.host || domain,
        path: config.path || "/trojan",
        sni: config.host || domain,
        fp: "chrome",
      });
      return `trojan://${config.password || config.uuid}@${domain}:${config.port || 443}?${params.toString()}#${encodeURIComponent(config.name)}`;
    }
    case "shadowsocks": {
      const userInfo = btoa(`${config.method}:${config.password}`);
      const plugin = config.plugin ? `?plugin=${encodeURIComponent(config.plugin)}` : "";
      return `ss://${userInfo}@${domain}:${config.port || 443}${plugin}#${encodeURIComponent(config.name)}`;
    }
    case "hysteria2": {
      const params = new URLSearchParams({
        sni: config.sni || domain,
        obfs: config.obfs || "salamander",
        "obfs-password": config.obfsPassword || "",
      });
      return `hysteria2://${config.password}@${domain}:${config.port || 443}?${params.toString()}#${encodeURIComponent(config.name)}`;
    }
    case "tuic": {
      const params = new URLSearchParams({
        congestion_control: config.congestion || "bbr",
        udp_relay_mode: config.udpRelayMode || "native",
        alpn: config.alpn || "h3",
        sni: config.sni || domain,
      });
      return `tuic://${config.uuid}:${config.password}@${domain}:${config.port || 443}?${params.toString()}#${encodeURIComponent(config.name)}`;
    }
    default:
      return "";
  }
}

// ============================================================
// KV HELPERS
// ============================================================
async function listAllConfigs(env) {
  const list = await env.VPN_KV.list({ prefix: "config_" });
  const configs = [];
  for (const key of list.keys) {
    const raw = await env.VPN_KV.get(key.name);
    if (raw) configs.push(JSON.parse(raw));
  }
  return configs.sort((a, b) => b.counter - a.counter);
}

// ============================================================
// CRYPTO HELPERS
// ============================================================
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password + "vpn_salt_2024");
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}

async function verifyPassword(password, hash) {
  const computed = await hashPassword(password);
  return computed === hash;
}

async function generateToken(seed) {
  const encoder = new TextEncoder();
  const data = encoder.encode(seed + Math.random().toString());
  const hash = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, "0")).join("");
}

function generateUUID() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => {
    const r = (Math.random() * 16) | 0;
    return (c === "x" ? r : (r & 0x3) | 0x8).toString(16);
  });
}

function generateID() {
  return Date.now().toString(36) + Math.random().toString(36).substr(2, 5);
}

function generatePassword(len = 16) {
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789@#$!";
  let result = "";
  for (let i = 0; i < len; i++) result += chars[Math.floor(Math.random() * chars.length)];
  return result;
}

// ============================================================
// PANEL HTML (Single Page App)
// ============================================================
function getPanelHTML() {
  return `<!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>VPN Panel</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=Vazirmatn:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  :root {
    --bg: #0a0e1a;
    --bg2: #0f1525;
    --bg3: #141c30;
    --border: #1e2d4a;
    --border2: #243558;
    --accent: #3b82f6;
    --accent2: #60a5fa;
    --accent3: #1d4ed8;
    --green: #10b981;
    --red: #ef4444;
    --orange: #f59e0b;
    --purple: #8b5cf6;
    --cyan: #06b6d4;
    --text: #e2e8f0;
    --text2: #94a3b8;
    --text3: #64748b;
    --card: #0f1525;
    --shadow: 0 4px 24px rgba(0,0,0,.5);
    --radius: 12px;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Vazirmatn',sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}
  body::before{content:'';position:fixed;inset:0;background:radial-gradient(ellipse at 20% 20%,rgba(59,130,246,.08) 0%,transparent 60%),radial-gradient(ellipse at 80% 80%,rgba(139,92,246,.06) 0%,transparent 60%);pointer-events:none;z-index:0}

  /* ---- Auth Screens ---- */
  .auth-wrap{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;z-index:100;background:var(--bg)}
  .auth-card{background:var(--bg2);border:1px solid var(--border);border-radius:20px;padding:48px 40px;width:100%;max-width:420px;box-shadow:var(--shadow);position:relative;overflow:hidden}
  .auth-card::before{content:'';position:absolute;top:-1px;left:20%;right:20%;height:2px;background:linear-gradient(90deg,transparent,var(--accent),transparent)}
  .auth-logo{text-align:center;margin-bottom:32px}
  .auth-logo .icon{width:64px;height:64px;background:linear-gradient(135deg,var(--accent3),var(--accent));border-radius:16px;display:inline-flex;align-items:center;justify-content:center;font-size:28px;margin-bottom:16px;box-shadow:0 8px 32px rgba(59,130,246,.3)}
  .auth-logo h1{font-size:24px;font-weight:700;margin-bottom:4px}
  .auth-logo p{color:var(--text2);font-size:14px}
  .field{margin-bottom:20px}
  .field label{display:block;font-size:13px;color:var(--text2);margin-bottom:8px;font-weight:500}
  .field input,.field select,.field textarea{width:100%;background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:12px 16px;color:var(--text);font-family:'Vazirmatn',sans-serif;font-size:14px;outline:none;transition:.2s}
  .field input:focus,.field select:focus,.field textarea:focus{border-color:var(--accent);box-shadow:0 0 0 3px rgba(59,130,246,.15)}
  .field input[dir="ltr"]{direction:ltr;text-align:left}
  .btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;padding:12px 24px;border-radius:10px;border:none;cursor:pointer;font-family:'Vazirmatn',sans-serif;font-size:14px;font-weight:600;transition:.2s;text-decoration:none}
  .btn-primary{background:linear-gradient(135deg,var(--accent3),var(--accent));color:#fff;box-shadow:0 4px 16px rgba(59,130,246,.3)}
  .btn-primary:hover{transform:translateY(-1px);box-shadow:0 6px 20px rgba(59,130,246,.4)}
  .btn-secondary{background:var(--bg3);color:var(--text);border:1px solid var(--border)}
  .btn-secondary:hover{border-color:var(--border2);background:var(--border)}
  .btn-danger{background:rgba(239,68,68,.15);color:var(--red);border:1px solid rgba(239,68,68,.3)}
  .btn-danger:hover{background:rgba(239,68,68,.25)}
  .btn-success{background:rgba(16,185,129,.15);color:var(--green);border:1px solid rgba(16,185,129,.3)}
  .btn-success:hover{background:rgba(16,185,129,.25)}
  .btn-full{width:100%}
  .btn-sm{padding:8px 14px;font-size:12px;border-radius:8px}
  .error-msg{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:var(--red);padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:16px;display:none}
  .success-msg{background:rgba(16,185,129,.1);border:1px solid rgba(16,185,129,.3);color:var(--green);padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:16px;display:none}

  /* ---- Layout ---- */
  .layout{display:flex;min-height:100vh;position:relative;z-index:1}
  .sidebar{width:260px;background:var(--bg2);border-left:1px solid var(--border);display:flex;flex-direction:column;position:fixed;top:0;right:0;bottom:0;z-index:50;transition:.3s}
  .sidebar-logo{padding:24px 20px;border-bottom:1px solid var(--border)}
  .sidebar-logo .logo-icon{width:40px;height:40px;background:linear-gradient(135deg,var(--accent3),var(--accent));border-radius:10px;display:inline-flex;align-items:center;justify-content:center;font-size:18px;margin-left:10px}
  .sidebar-logo .logo-text{font-size:16px;font-weight:700;display:inline-block;vertical-align:middle}
  .sidebar-logo .logo-ver{font-size:11px;color:var(--text3);display:block;margin-right:50px}
  .nav{flex:1;padding:16px 12px;overflow-y:auto}
  .nav-item{display:flex;align-items:center;gap:12px;padding:11px 14px;border-radius:10px;cursor:pointer;color:var(--text2);font-size:14px;font-weight:500;transition:.15s;margin-bottom:4px;border:1px solid transparent}
  .nav-item:hover{background:var(--bg3);color:var(--text)}
  .nav-item.active{background:rgba(59,130,246,.12);color:var(--accent2);border-color:rgba(59,130,246,.2)}
  .nav-icon{font-size:18px;width:20px;text-align:center}
  .nav-section{font-size:11px;color:var(--text3);font-weight:600;letter-spacing:.08em;text-transform:uppercase;padding:12px 14px 6px}
  .sidebar-footer{padding:16px;border-top:1px solid var(--border)}
  .main{margin-right:260px;padding:28px;flex:1;min-height:100vh}
  .page{display:none}
  .page.active{display:block}

  /* ---- Topbar ---- */
  .topbar{display:flex;align-items:center;justify-content:space-between;margin-bottom:28px}
  .page-title{font-size:22px;font-weight:700}
  .page-subtitle{font-size:13px;color:var(--text2);margin-top:2px}
  .topbar-actions{display:flex;gap:10px;align-items:center}

  /* ---- Cards ---- */
  .card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:24px;transition:.2s}
  .card:hover{border-color:var(--border2)}
  .stat-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-bottom:28px}
  .stat-card{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:20px;position:relative;overflow:hidden}
  .stat-card::after{content:'';position:absolute;top:0;right:0;width:60px;height:60px;border-radius:0 0 0 60px;opacity:.12}
  .stat-card.blue::after{background:var(--accent)}
  .stat-card.green::after{background:var(--green)}
  .stat-card.red::after{background:var(--red)}
  .stat-card.purple::after{background:var(--purple)}
  .stat-label{font-size:12px;color:var(--text2);margin-bottom:8px;font-weight:500}
  .stat-value{font-size:28px;font-weight:700}
  .stat-card.blue .stat-value{color:var(--accent2)}
  .stat-card.green .stat-value{color:var(--green)}
  .stat-card.red .stat-value{color:var(--red)}
  .stat-card.purple .stat-value{color:var(--purple)}
  .stat-icon{font-size:24px;margin-bottom:12px}

  /* ---- Table ---- */
  .table-wrap{background:var(--card);border:1px solid var(--border);border-radius:var(--radius);overflow:hidden}
  .table-header{padding:16px 20px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
  .search-box{display:flex;align-items:center;gap:8px;background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:8px 12px;flex:1;max-width:300px}
  .search-box input{background:none;border:none;outline:none;color:var(--text);font-family:'Vazirmatn',sans-serif;font-size:13px;width:100%}
  .filter-select{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:8px 12px;color:var(--text);font-family:'Vazirmatn',sans-serif;font-size:13px;outline:none}
  table{width:100%;border-collapse:collapse}
  th{padding:12px 16px;text-align:right;font-size:11px;font-weight:600;color:var(--text3);text-transform:uppercase;letter-spacing:.06em;border-bottom:1px solid var(--border)}
  td{padding:14px 16px;border-bottom:1px solid rgba(30,45,74,.5);font-size:13px;vertical-align:middle}
  tr:last-child td{border-bottom:none}
  tr:hover td{background:rgba(255,255,255,.02)}
  .config-name{font-weight:600;color:var(--text)}
  .config-uuid{font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--text3)}
  .badge{display:inline-flex;align-items:center;gap:4px;padding:3px 10px;border-radius:20px;font-size:11px;font-weight:600}
  .badge-active{background:rgba(16,185,129,.12);color:var(--green);border:1px solid rgba(16,185,129,.2)}
  .badge-disabled{background:rgba(100,116,139,.12);color:var(--text3);border:1px solid rgba(100,116,139,.2)}
  .badge-expired{background:rgba(239,68,68,.12);color:var(--red);border:1px solid rgba(239,68,68,.2)}
  .proto-badge{padding:3px 8px;border-radius:6px;font-size:10px;font-weight:700;text-transform:uppercase;font-family:'JetBrains Mono',monospace}
  .proto-vless{background:rgba(59,130,246,.12);color:var(--accent2)}
  .proto-vmess{background:rgba(139,92,246,.12);color:var(--purple)}
  .proto-trojan{background:rgba(245,158,11,.12);color:var(--orange)}
  .proto-shadowsocks{background:rgba(6,182,212,.12);color:var(--cyan)}
  .proto-hysteria2{background:rgba(16,185,129,.12);color:var(--green)}
  .proto-tuic{background:rgba(239,68,68,.12);color:var(--red)}
  .actions{display:flex;gap:6px;align-items:center}
  .icon-btn{width:32px;height:32px;border-radius:8px;border:1px solid var(--border);background:var(--bg3);color:var(--text2);cursor:pointer;display:inline-flex;align-items:center;justify-content:center;font-size:14px;transition:.15s}
  .icon-btn:hover{border-color:var(--border2);color:var(--text);background:var(--border)}
  .icon-btn.danger:hover{border-color:rgba(239,68,68,.4);color:var(--red);background:rgba(239,68,68,.1)}
  .icon-btn.success:hover{border-color:rgba(16,185,129,.4);color:var(--green);background:rgba(16,185,129,.1)}
  .expire-date{font-size:12px}
  .expire-ok{color:var(--green)}
  .expire-warn{color:var(--orange)}
  .expire-bad{color:var(--red)}
  .empty-state{text-align:center;padding:60px 20px;color:var(--text3)}
  .empty-state .empty-icon{font-size:48px;margin-bottom:16px}
  .empty-state p{font-size:14px}

  /* ---- Modal ---- */
  .modal-overlay{position:fixed;inset:0;background:rgba(0,0,0,.7);z-index:200;display:flex;align-items:center;justify-content:center;padding:20px;backdrop-filter:blur(4px)}
  .modal{background:var(--bg2);border:1px solid var(--border);border-radius:20px;width:100%;max-width:560px;max-height:90vh;overflow-y:auto;position:relative}
  .modal-header{padding:24px 24px 16px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--bg2);z-index:1}
  .modal-title{font-size:18px;font-weight:700}
  .modal-close{width:32px;height:32px;border-radius:8px;border:1px solid var(--border);background:transparent;color:var(--text2);cursor:pointer;display:flex;align-items:center;justify-content:center;font-size:18px;transition:.15s}
  .modal-close:hover{background:rgba(239,68,68,.1);color:var(--red);border-color:rgba(239,68,68,.3)}
  .modal-body{padding:24px}
  .modal-footer{padding:16px 24px;border-top:1px solid var(--border);display:flex;gap:10px;justify-content:flex-end}

  /* ---- Config link display ---- */
  .config-link-box{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:14px;font-family:'JetBrains Mono',monospace;font-size:11px;color:var(--text2);word-break:break-all;line-height:1.6;position:relative;max-height:100px;overflow:auto}
  .qr-wrap{text-align:center;padding:16px}
  .tabs{display:flex;gap:4px;margin-bottom:20px;background:var(--bg3);border-radius:10px;padding:4px}
  .tab{flex:1;padding:8px;border-radius:8px;border:none;background:transparent;color:var(--text2);font-family:'Vazirmatn',sans-serif;font-size:13px;font-weight:500;cursor:pointer;transition:.15s}
  .tab.active{background:var(--bg2);color:var(--text);box-shadow:var(--shadow)}

  /* ---- Proto selector ---- */
  .proto-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:8px}
  .proto-option{padding:10px 8px;border-radius:10px;border:2px solid var(--border);background:var(--bg3);cursor:pointer;text-align:center;transition:.15s}
  .proto-option:hover{border-color:var(--border2)}
  .proto-option.selected{border-color:var(--accent);background:rgba(59,130,246,.1)}
  .proto-option .proto-name{font-size:12px;font-weight:700;text-transform:uppercase;font-family:'JetBrains Mono',monospace;margin-top:4px}
  .proto-option .proto-icon{font-size:22px}

  /* ---- Settings ---- */
  .settings-section{margin-bottom:28px}
  .settings-section h3{font-size:15px;font-weight:600;margin-bottom:16px;padding-bottom:10px;border-bottom:1px solid var(--border)}
  .two-col{display:grid;grid-template-columns:1fr 1fr;gap:16px}

  /* ---- Toast ---- */
  .toast-container{position:fixed;bottom:24px;left:24px;z-index:999;display:flex;flex-direction:column;gap:8px}
  .toast{background:var(--bg2);border:1px solid var(--border);border-radius:10px;padding:12px 16px;font-size:13px;box-shadow:var(--shadow);animation:slideIn .2s ease;display:flex;align-items:center;gap:10px;min-width:260px}
  .toast.success{border-color:rgba(16,185,129,.3)}
  .toast.error{border-color:rgba(239,68,68,.3)}
  .toast.info{border-color:rgba(59,130,246,.3)}
  @keyframes slideIn{from{transform:translateX(-20px);opacity:0}to{transform:translateX(0);opacity:1}}

  /* ---- Scrollbar ---- */
  ::-webkit-scrollbar{width:6px;height:6px}
  ::-webkit-scrollbar-track{background:transparent}
  ::-webkit-scrollbar-thumb{background:var(--border2);border-radius:3px}

  /* ---- Responsive ---- */
  @media(max-width:900px){
    .sidebar{transform:translateX(100%)}
    .sidebar.open{transform:translateX(0)}
    .main{margin-right:0}
    .stat-grid{grid-template-columns:repeat(2,1fr)}
    .two-col{grid-template-columns:1fr}
  }
  @media(max-width:600px){
    .stat-grid{grid-template-columns:1fr 1fr}
    .proto-grid{grid-template-columns:repeat(2,1fr)}
    .main{padding:16px}
  }
</style>
</head>
<body>

<!-- ========== AUTH: SETUP ========== -->
<div class="auth-wrap" id="setupScreen" style="display:none">
  <div class="auth-card">
    <div class="auth-logo">
      <div class="icon">🛡️</div>
      <h1>راه‌اندازی پنل</h1>
      <p>اولین بار است که وارد می‌شوید. رمز عبور مدیریت را تعیین کنید</p>
    </div>
    <div id="setupError" class="error-msg"></div>
    <div class="field">
      <label>رمز عبور مدیریت</label>
      <input type="password" id="setupPw" placeholder="حداقل ۶ کاراکتر" dir="ltr"/>
    </div>
    <div class="field">
      <label>تکرار رمز عبور</label>
      <input type="password" id="setupPw2" placeholder="رمز را دوباره وارد کنید" dir="ltr"/>
    </div>
    <button class="btn btn-primary btn-full" onclick="doSetup()">🚀 شروع به کار</button>
  </div>
</div>

<!-- ========== AUTH: LOGIN ========== -->
<div class="auth-wrap" id="loginScreen" style="display:none">
  <div class="auth-card">
    <div class="auth-logo">
      <div class="icon">🛡️</div>
      <h1>VPN Panel</h1>
      <p>رمز عبور مدیریت را وارد کنید</p>
    </div>
    <div id="loginError" class="error-msg"></div>
    <div class="field">
      <label>رمز عبور</label>
      <input type="password" id="loginPw" placeholder="رمز عبور..." dir="ltr" onkeydown="if(event.key==='Enter')doLogin()"/>
    </div>
    <button class="btn btn-primary btn-full" onclick="doLogin()">ورود به پنل</button>
  </div>
</div>

<!-- ========== MAIN PANEL ========== -->
<div class="layout" id="mainPanel" style="display:none">

  <!-- Sidebar -->
  <nav class="sidebar" id="sidebar">
    <div class="sidebar-logo">
      <span class="logo-icon">🛡️</span>
      <span class="logo-text">VPN Panel</span>
      <span class="logo-ver">v2.0 | Workers</span>
    </div>
    <div class="nav">
      <div class="nav-section">منو</div>
      <div class="nav-item active" onclick="showPage('dashboard')">
        <span class="nav-icon">📊</span> داشبورد
      </div>
      <div class="nav-item" onclick="showPage('configs')">
        <span class="nav-icon">🔑</span> کانفیگ‌ها
      </div>
      <div class="nav-item" onclick="showPage('create')">
        <span class="nav-icon">➕</span> ایجاد کانفیگ
      </div>
      <div class="nav-item" onclick="showPage('bulk')">
        <span class="nav-icon">📦</span> ایجاد گروهی
      </div>
      <div class="nav-section">مدیریت</div>
      <div class="nav-item" onclick="showPage('settings')">
        <span class="nav-icon">⚙️</span> تنظیمات
      </div>
      <div class="nav-item" onclick="showPage('password')">
        <span class="nav-icon">🔒</span> تغییر رمز
      </div>
      <div class="nav-item" onclick="showPage('telegram')">
        <span class="nav-icon">📱</span> ربات تلگرام
      </div>
    </div>
    <div class="sidebar-footer">
      <button class="btn btn-secondary btn-full btn-sm" onclick="doLogout()">🚪 خروج</button>
    </div>
  </nav>

  <!-- Main Content -->
  <main class="main">

    <!-- ======= DASHBOARD ======= -->
    <div class="page active" id="page-dashboard">
      <div class="topbar">
        <div>
          <div class="page-title">📊 داشبورد</div>
          <div class="page-subtitle">خلاصه وضعیت پنل</div>
        </div>
        <button class="btn btn-primary" onclick="loadDashboard()">🔄 به‌روزرسانی</button>
      </div>
      <div class="stat-grid">
        <div class="stat-card blue"><div class="stat-icon">🔑</div><div class="stat-label">کل کانفیگ‌ها</div><div class="stat-value" id="stat-total">-</div></div>
        <div class="stat-card green"><div class="stat-icon">✅</div><div class="stat-label">فعال</div><div class="stat-value" id="stat-active">-</div></div>
        <div class="stat-card red"><div class="stat-icon">⏰</div><div class="stat-label">منقضی</div><div class="stat-value" id="stat-expired">-</div></div>
        <div class="stat-card purple"><div class="stat-icon">🚫</div><div class="stat-label">غیرفعال</div><div class="stat-value" id="stat-disabled">-</div></div>
      </div>
      <div class="card">
        <h3 style="font-size:15px;font-weight:600;margin-bottom:16px">📋 آخرین کانفیگ‌ها</h3>
        <div id="recentConfigs" style="color:var(--text2);font-size:13px">در حال بارگذاری...</div>
      </div>
    </div>

    <!-- ======= CONFIGS LIST ======= -->
    <div class="page" id="page-configs">
      <div class="topbar">
        <div>
          <div class="page-title">🔑 کانفیگ‌ها</div>
          <div class="page-subtitle">لیست تمام کانفیگ‌های VPN</div>
        </div>
        <button class="btn btn-primary" onclick="showPage('create')">➕ کانفیگ جدید</button>
      </div>
      <div class="table-wrap">
        <div class="table-header">
          <div class="search-box">
            <span>🔍</span>
            <input type="text" id="searchInput" placeholder="جستجوی نام یا UUID..." oninput="filterConfigs()"/>
          </div>
          <select class="filter-select" id="protoFilter" onchange="filterConfigs()">
            <option value="">همه پروتکل‌ها</option>
            <option value="vless">VLESS</option>
            <option value="vmess">VMess</option>
            <option value="trojan">Trojan</option>
            <option value="shadowsocks">Shadowsocks</option>
            <option value="hysteria2">Hysteria2</option>
            <option value="tuic">TUIC</option>
          </select>
          <button class="btn btn-secondary btn-sm" onclick="loadConfigs()">🔄</button>
        </div>
        <div id="configsTableWrap">
          <div class="empty-state"><div class="empty-icon">🔑</div><p>در حال بارگذاری...</p></div>
        </div>
      </div>
    </div>

    <!-- ======= CREATE CONFIG ======= -->
    <div class="page" id="page-create">
      <div class="topbar">
        <div>
          <div class="page-title">➕ ایجاد کانفیگ</div>
          <div class="page-subtitle">کانفیگ VPN جدید بسازید</div>
        </div>
      </div>
      <div class="card" style="max-width:680px">
        <div id="createError" class="error-msg"></div>
        <div id="createSuccess" class="success-msg"></div>

        <div class="field">
          <label>نام کانفیگ</label>
          <input type="text" id="cfgName" placeholder="مثلاً: کاربر-۱"/>
        </div>

        <div class="field">
          <label>پروتکل</label>
          <div class="proto-grid">
            <div class="proto-option selected" onclick="selectProto('vless',this)">
              <div class="proto-icon">⚡</div>
              <div class="proto-name">VLESS</div>
            </div>
            <div class="proto-option" onclick="selectProto('vmess',this)">
              <div class="proto-icon">🔮</div>
              <div class="proto-name">VMess</div>
            </div>
            <div class="proto-option" onclick="selectProto('trojan',this)">
              <div class="proto-icon">🐴</div>
              <div class="proto-name">Trojan</div>
            </div>
            <div class="proto-option" onclick="selectProto('shadowsocks',this)">
              <div class="proto-icon">🌑</div>
              <div class="proto-name">SS</div>
            </div>
            <div class="proto-option" onclick="selectProto('hysteria2',this)">
              <div class="proto-icon">🚀</div>
              <div class="proto-name">Hy2</div>
            </div>
            <div class="proto-option" onclick="selectProto('tuic',this)">
              <div class="proto-icon">💡</div>
              <div class="proto-name">TUIC</div>
            </div>
          </div>
        </div>

        <div id="protoFields">
          <!-- Dynamic fields based on protocol -->
        </div>

        <div class="two-col">
          <div class="field">
            <label>مدت اعتبار (روز)</label>
            <input type="number" id="cfgExpire" value="30" min="1" max="365"/>
          </div>
          <div class="field">
            <label>ترافیک (گیگابایت)</label>
            <input type="number" id="cfgTraffic" value="50" min="1" max="1000"/>
          </div>
        </div>

        <div class="field">
          <label>یادداشت (اختیاری)</label>
          <textarea id="cfgNote" rows="2" placeholder="توضیحات..."></textarea>
        </div>

        <div class="field">
          <label>ایمیل کاربر (اختیاری)</label>
          <input type="email" id="cfgEmail" placeholder="user@example.com" dir="ltr"/>
        </div>

        <button class="btn btn-primary" style="width:100%" onclick="createConfig()">🚀 ایجاد کانفیگ</button>
      </div>
    </div>

    <!-- ======= BULK CREATE ======= -->
    <div class="page" id="page-bulk">
      <div class="topbar">
        <div>
          <div class="page-title">📦 ایجاد گروهی</div>
          <div class="page-subtitle">چندین کانفیگ یکجا بسازید</div>
        </div>
      </div>
      <div class="card" style="max-width:500px">
        <div id="bulkError" class="error-msg"></div>
        <div id="bulkSuccess" class="success-msg"></div>
        <div class="field">
          <label>پروتکل</label>
          <select id="bulkProto">
            <option value="vless">VLESS</option>
            <option value="vmess">VMess</option>
            <option value="trojan">Trojan</option>
            <option value="shadowsocks">Shadowsocks</option>
            <option value="hysteria2">Hysteria2</option>
            <option value="tuic">TUIC</option>
          </select>
        </div>
        <div class="field">
          <label>پیشوند نام</label>
          <input type="text" id="bulkPrefix" placeholder="مثلاً: user"/>
        </div>
        <div class="two-col">
          <div class="field">
            <label>تعداد (حداکثر ۲۰)</label>
            <input type="number" id="bulkCount" value="5" min="1" max="20"/>
          </div>
          <div class="field">
            <label>اعتبار (روز)</label>
            <input type="number" id="bulkExpire" value="30"/>
          </div>
        </div>
        <div class="field">
          <label>ترافیک هر کانفیگ (GB)</label>
          <input type="number" id="bulkTraffic" value="50"/>
        </div>
        <button class="btn btn-primary btn-full" onclick="bulkCreate()">📦 ایجاد گروهی</button>
        <div id="bulkResult" style="margin-top:16px"></div>
      </div>
    </div>

    <!-- ======= SETTINGS ======= -->
    <div class="page" id="page-settings">
      <div class="topbar">
        <div>
          <div class="page-title">⚙️ تنظیمات</div>
          <div class="page-subtitle">پیکربندی پنل</div>
        </div>
      </div>
      <div class="card" style="max-width:620px">
        <div id="settingsMsg" class="success-msg"></div>
        <div class="settings-section">
          <h3>🌐 تنظیمات دامنه</h3>
          <div class="field">
            <label>دامنه Workers</label>
            <input type="text" id="sDomain" placeholder="xxx.workers.dev" dir="ltr"/>
          </div>
          <div class="field">
            <label>نام پنل</label>
            <input type="text" id="sSiteName" placeholder="VPN Panel"/>
          </div>
        </div>
        <div class="settings-section">
          <h3>🤖 ربات تلگرام</h3>
          <div class="field">
            <label>توکن ربات</label>
            <input type="text" id="sTgToken" placeholder="123456:ABC..." dir="ltr"/>
          </div>
          <div class="field">
            <label>آیدی عددی ادمین</label>
            <input type="text" id="sTgAdmin" placeholder="1234567890" dir="ltr"/>
          </div>
        </div>
        <div class="settings-section">
          <h3>📋 پیش‌فرض‌ها</h3>
          <div class="two-col">
            <div class="field">
              <label>اعتبار پیش‌فرض (روز)</label>
              <input type="number" id="sExpire" value="30"/>
            </div>
            <div class="field">
              <label>ترافیک پیش‌فرض (GB)</label>
              <input type="number" id="sTraffic" value="50"/>
            </div>
          </div>
        </div>
        <button class="btn btn-primary" onclick="saveSettings()">💾 ذخیره تنظیمات</button>
      </div>
    </div>

    <!-- ======= CHANGE PASSWORD ======= -->
    <div class="page" id="page-password">
      <div class="topbar">
        <div>
          <div class="page-title">🔒 تغییر رمز عبور</div>
          <div class="page-subtitle">رمز عبور مدیریت را تغییر دهید</div>
        </div>
      </div>
      <div class="card" style="max-width:420px">
        <div id="pwError" class="error-msg"></div>
        <div id="pwSuccess" class="success-msg"></div>
        <div class="field">
          <label>رمز فعلی</label>
          <input type="password" id="pwOld" placeholder="رمز عبور فعلی" dir="ltr"/>
        </div>
        <div class="field">
          <label>رمز جدید</label>
          <input type="password" id="pwNew" placeholder="رمز عبور جدید (حداقل ۶ کاراکتر)" dir="ltr"/>
        </div>
        <div class="field">
          <label>تکرار رمز جدید</label>
          <input type="password" id="pwNew2" placeholder="تکرار رمز جدید" dir="ltr"/>
        </div>
        <button class="btn btn-primary" onclick="changePassword()">🔒 تغییر رمز</button>
      </div>
    </div>

    <!-- ======= TELEGRAM BOT GUIDE ======= -->
    <div class="page" id="page-telegram">
      <div class="topbar">
        <div>
          <div class="page-title">📱 ربات تلگرام</div>
          <div class="page-subtitle">راهنمای راه‌اندازی ربات</div>
        </div>
      </div>
      <div class="card">
        <h3 style="margin-bottom:16px;font-size:16px">🤖 Worker ربات تلگرام</h3>
        <p style="color:var(--text2);margin-bottom:16px;font-size:14px;line-height:1.7">
          برای فعال‌سازی ربات تلگرام، فایل <code style="background:var(--bg3);padding:2px 6px;border-radius:4px;font-family:monospace">telegram-bot.js</code> را به عنوان یک Worker جداگانه در Cloudflare deploy کنید.
          سپس در تنظیمات، توکن ربات و آیدی ادمین را وارد کنید.
        </p>
        <div style="background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:16px">
          <p style="font-size:13px;color:var(--text2);margin-bottom:10px"><strong style="color:var(--text)">دستورات ربات:</strong></p>
          <div style="display:flex;flex-direction:column;gap:8px;font-size:13px">
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/start</code><span style="color:var(--text2)">شروع و راهنما</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/new vless</code><span style="color:var(--text2)">ایجاد کانفیگ VLESS</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/new vmess</code><span style="color:var(--text2)">ایجاد کانفیگ VMess</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/new trojan</code><span style="color:var(--text2)">ایجاد کانفیگ Trojan</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/new ss</code><span style="color:var(--text2)">ایجاد Shadowsocks</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/new hy2</code><span style="color:var(--text2)">ایجاد Hysteria2</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/list</code><span style="color:var(--text2)">لیست همه کانفیگ‌ها</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/get [id]</code><span style="color:var(--text2)">دریافت لینک کانفیگ</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/del [id]</code><span style="color:var(--text2)">حذف کانفیگ</span></div>
            <div style="display:flex;gap:12px;align-items:flex-start"><code style="color:var(--accent2);min-width:120px">/stats</code><span style="color:var(--text2)">آمار کلی</span></div>
          </div>
        </div>
        <div style="background:rgba(59,130,246,.08);border:1px solid rgba(59,130,246,.2);border-radius:10px;padding:14px;font-size:13px;color:var(--text2)">
          💡 <strong style="color:var(--text)">نحوه راه‌اندازی Webhook:</strong><br>
          بعد از deploy کردن worker ربات، آدرس زیر را در مرورگر باز کنید:<br>
          <code style="color:var(--accent2);direction:ltr;display:block;margin-top:8px">https://api.telegram.org/bot[TOKEN]/setWebhook?url=https://[BOT-WORKER-URL]/webhook</code>
        </div>
      </div>
    </div>

  </main>
</div>

<!-- ========== CONFIG DETAIL MODAL ========== -->
<div class="modal-overlay" id="configModal" style="display:none" onclick="closeModal(event)">
  <div class="modal" onclick="event.stopPropagation()">
    <div class="modal-header">
      <div class="modal-title" id="modalTitle">جزئیات کانفیگ</div>
      <button class="modal-close" onclick="document.getElementById('configModal').style.display='none'">✕</button>
    </div>
    <div class="modal-body" id="modalBody"></div>
  </div>
</div>

<!-- Toast -->
<div class="toast-container" id="toastContainer"></div>

<!-- ========== SCRIPTS ========== -->
<script>
let authToken = localStorage.getItem('vpn_token') || '';
let allConfigs = [];
let selectedProto = 'vless';

// ============================================================
// INIT
// ============================================================
async function init() {
  const res = await fetch('/api/status');
  const data = await res.json();
  if (!data.configured) {
    document.getElementById('setupScreen').style.display = 'flex';
    return;
  }
  if (!authToken) {
    document.getElementById('loginScreen').style.display = 'flex';
    return;
  }
  // verify token
  try {
    const r = await api('GET', '/api/stats');
    showPanel();
  } catch {
    authToken = '';
    localStorage.removeItem('vpn_token');
    document.getElementById('loginScreen').style.display = 'flex';
  }
}

function showPanel() {
  document.getElementById('loginScreen').style.display = 'none';
  document.getElementById('setupScreen').style.display = 'none';
  document.getElementById('mainPanel').style.display = 'flex';
  loadDashboard();
  renderProtoFields();
}

// ============================================================
// AUTH
// ============================================================
async function doSetup() {
  const pw = document.getElementById('setupPw').value;
  const pw2 = document.getElementById('setupPw2').value;
  const err = document.getElementById('setupError');
  if (pw !== pw2) { showMsg(err, 'رمز عبورها یکسان نیستند'); return; }
  if (pw.length < 6) { showMsg(err, 'رمز عبور باید حداقل ۶ کاراکتر باشد'); return; }
  try {
    const res = await fetch('/api/setup', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({password: pw}) });
    const data = await res.json();
    if (data.success) {
      toast('✅ پنل با موفقیت راه‌اندازی شد', 'success');
      document.getElementById('setupScreen').style.display = 'none';
      document.getElementById('loginScreen').style.display = 'flex';
    } else { showMsg(err, data.error); }
  } catch(e) { showMsg(err, 'خطا در اتصال'); }
}

async function doLogin() {
  const pw = document.getElementById('loginPw').value;
  const err = document.getElementById('loginError');
  try {
    const res = await fetch('/api/login', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({password: pw}) });
    const data = await res.json();
    if (data.success) {
      authToken = data.token;
      localStorage.setItem('vpn_token', authToken);
      toast('✅ خوش آمدید!', 'success');
      showPanel();
    } else { showMsg(err, data.error || 'رمز عبور اشتباه است'); }
  } catch(e) { showMsg(err, 'خطا در اتصال'); }
}

async function doLogout() {
  try { await api('POST', '/api/logout'); } catch {}
  authToken = '';
  localStorage.removeItem('vpn_token');
  location.reload();
}

// ============================================================
// API HELPER
// ============================================================
async function api(method, path, body) {
  const opts = { method, headers: { 'Authorization': 'Bearer ' + authToken, 'Content-Type': 'application/json' } };
  if (body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const data = await res.json();
  if (res.status === 401) { doLogout(); throw new Error('Unauthorized'); }
  if (!res.ok && data.error) throw new Error(data.error);
  return data;
}

// ============================================================
// NAVIGATION
// ============================================================
function showPage(page) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById('page-' + page)?.classList.add('active');
  document.querySelectorAll('.nav-item').forEach(n => {
    if (n.textContent.includes(getPageLabel(page))) n.classList.add('active');
  });
  if (page === 'dashboard') loadDashboard();
  if (page === 'configs') loadConfigs();
  if (page === 'settings') loadSettings();
}

function getPageLabel(p) {
  return {dashboard:'داشبورد',configs:'کانفیگ',create:'ایجاد',bulk:'گروهی',settings:'تنظیمات',password:'تغییر',telegram:'تلگرام'}[p] || '';
}

// ============================================================
// DASHBOARD
// ============================================================
async function loadDashboard() {
  try {
    const stats = await api('GET', '/api/stats');
    document.getElementById('stat-total').textContent = stats.total;
    document.getElementById('stat-active').textContent = stats.active;
    document.getElementById('stat-expired').textContent = stats.expired;
    document.getElementById('stat-disabled').textContent = stats.disabled;
    const configs = await api('GET', '/api/configs');
    const recent = configs.slice(0, 5);
    const html = recent.length ? recent.map(c => `
      <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 0;border-bottom:1px solid var(--border)">
        <div>
          <span class="proto-badge proto-${c.protocol}">${c.protocol.toUpperCase()}</span>
          <span style="font-weight:600;margin-right:10px">${esc(c.name)}</span>
        </div>
        <div style="display:flex;gap:8px;align-items:center">
          ${statusBadge(c)}
          <button class="btn btn-secondary btn-sm" onclick="showConfigDetail('${c.id}')">👁️</button>
        </div>
      </div>`).join('') :
      '<p style="color:var(--text3)">هنوز کانفیگی ایجاد نشده</p>';
    document.getElementById('recentConfigs').innerHTML = html;
  } catch(e) { toast('خطا در بارگذاری داشبورد', 'error'); }
}

// ============================================================
// CONFIGS LIST
// ============================================================
async function loadConfigs() {
  document.getElementById('configsTableWrap').innerHTML = '<div class="empty-state"><div class="empty-icon">⏳</div><p>در حال بارگذاری...</p></div>';
  try {
    allConfigs = await api('GET', '/api/configs');
    renderConfigsTable(allConfigs);
  } catch(e) { toast('خطا در بارگذاری کانفیگ‌ها', 'error'); }
}

function filterConfigs() {
  const search = document.getElementById('searchInput').value.toLowerCase();
  const proto = document.getElementById('protoFilter').value;
  let filtered = allConfigs;
  if (search) filtered = filtered.filter(c => c.name.toLowerCase().includes(search) || (c.uuid||'').toLowerCase().includes(search));
  if (proto) filtered = filtered.filter(c => c.protocol === proto);
  renderConfigsTable(filtered);
}

function renderConfigsTable(configs) {
  if (!configs.length) {
    document.getElementById('configsTableWrap').innerHTML = '<div class="empty-state"><div class="empty-icon">🔑</div><p>کانفیگی یافت نشد</p></div>';
    return;
  }
  const rows = configs.map(c => {
    const exp = new Date(c.expireDate);
    const daysLeft = Math.floor((exp - Date.now()) / 86400000);
    const expClass = daysLeft < 0 ? 'expire-bad' : daysLeft < 7 ? 'expire-warn' : 'expire-ok';
    const expText = daysLeft < 0 ? 'منقضی' : daysLeft === 0 ? 'امروز' : daysLeft + ' روز';
    return `<tr>
      <td><div class="config-name">${esc(c.name)}</div><div class="config-uuid">${(c.uuid||c.password||'').substring(0,20)}...</div></td>
      <td><span class="proto-badge proto-${c.protocol}">${c.protocol.toUpperCase()}</span></td>
      <td>${statusBadge(c)}</td>
      <td><span class="expire-date ${expClass}">${expText}</span></td>
      <td>${c.trafficGB} GB</td>
      <td>
        <div class="actions">
          <button class="icon-btn" title="جزئیات" onclick="showConfigDetail('${c.id}')">👁️</button>
          <button class="icon-btn success" title="لینک" onclick="showConfigLink('${c.id}')">🔗</button>
          <button class="icon-btn" title="${c.enabled?'غیرفعال':'فعال'}" onclick="toggleConfig('${c.id}')">
            ${c.enabled ? '⏸️' : '▶️'}
          </button>
          <button class="icon-btn danger" title="حذف" onclick="deleteConfig('${c.id}','${esc(c.name)}')">🗑️</button>
        </div>
      </td>
    </tr>`;
  }).join('');
  document.getElementById('configsTableWrap').innerHTML = `
    <table>
      <thead><tr>
        <th>نام / UUID</th><th>پروتکل</th><th>وضعیت</th><th>انقضا</th><th>ترافیک</th><th>عملیات</th>
      </tr></thead>
      <tbody>${rows}</tbody>
    </table>`;
}

function statusBadge(c) {
  const expired = new Date(c.expireDate) <= new Date();
  if (!c.enabled) return '<span class="badge badge-disabled">🚫 غیرفعال</span>';
  if (expired) return '<span class="badge badge-expired">⏰ منقضی</span>';
  return '<span class="badge badge-active">✅ فعال</span>';
}

// ============================================================
// CONFIG DETAIL MODAL
// ============================================================
async function showConfigDetail(id) {
  const config = allConfigs.find(c => c.id === id) || await api('GET', '/api/configs/' + id);
  document.getElementById('modalTitle').textContent = '🔑 ' + config.name;
  const exp = new Date(config.expireDate);
  const daysLeft = Math.floor((exp - Date.now()) / 86400000);
  document.getElementById('modalBody').innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:20px">
      <div style="background:var(--bg3);border-radius:10px;padding:14px">
        <div style="font-size:11px;color:var(--text3);margin-bottom:4px">پروتکل</div>
        <div class="proto-badge proto-${config.protocol}" style="font-size:13px">${config.protocol.toUpperCase()}</div>
      </div>
      <div style="background:var(--bg3);border-radius:10px;padding:14px">
        <div style="font-size:11px;color:var(--text3);margin-bottom:4px">وضعیت</div>
        ${statusBadge(config)}
      </div>
      <div style="background:var(--bg3);border-radius:10px;padding:14px">
        <div style="font-size:11px;color:var(--text3);margin-bottom:4px">انقضا</div>
        <div style="font-size:13px;color:${daysLeft<0?'var(--red)':daysLeft<7?'var(--orange)':'var(--green)'}">${daysLeft<0?'منقضی شده':daysLeft+' روز مانده'}</div>
      </div>
      <div style="background:var(--bg3);border-radius:10px;padding:14px">
        <div style="font-size:11px;color:var(--text3);margin-bottom:4px">ترافیک</div>
        <div style="font-size:13px">${config.trafficGB} GB</div>
      </div>
    </div>
    <div style="margin-bottom:16px">
      <div style="font-size:12px;color:var(--text3);margin-bottom:6px">UUID / رمز</div>
      <div class="config-link-box">${esc(config.uuid || config.password || '-')}</div>
    </div>
    ${config.host ? `<div style="margin-bottom:16px"><div style="font-size:12px;color:var(--text3);margin-bottom:6px">هاست</div><div class="config-link-box">${esc(config.host)}</div></div>` : ''}
    ${config.note ? `<div style="margin-bottom:16px"><div style="font-size:12px;color:var(--text3);margin-bottom:6px">یادداشت</div><div style="font-size:13px;color:var(--text2)">${esc(config.note)}</div></div>` : ''}
    <div style="display:flex;gap:10px;flex-wrap:wrap">
      <button class="btn btn-primary" onclick="showConfigLink('${config.id}')">🔗 دریافت لینک</button>
      <button class="btn btn-${config.enabled?'secondary':'success'}" onclick="toggleConfig('${config.id}');document.getElementById('configModal').style.display='none'">
        ${config.enabled ? '⏸️ غیرفعال کردن' : '▶️ فعال کردن'}
      </button>
      <button class="btn btn-danger" onclick="deleteConfig('${config.id}','${esc(config.name)}');document.getElementById('configModal').style.display='none'">🗑️ حذف</button>
    </div>`;
  document.getElementById('configModal').style.display = 'flex';
}

async function showConfigLink(id) {
  try {
    const data = await api('GET', '/api/configs/' + id + '/link');
    document.getElementById('modalTitle').textContent = '🔗 لینک کانفیگ';
    document.getElementById('modalBody').innerHTML = `
      <div style="margin-bottom:16px">
        <div style="font-size:12px;color:var(--text3);margin-bottom:6px">لینک اتصال</div>
        <div class="config-link-box" id="configLinkText" dir="ltr">${esc(data.link)}</div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px" onclick="copyText('${esc(data.link)}')">📋 کپی لینک</button>
      </div>
      <div style="margin-bottom:16px">
        <div style="font-size:12px;color:var(--text3);margin-bottom:6px">لینک اشتراک (Subscription)</div>
        <div class="config-link-box" dir="ltr">${esc(data.subLink)}</div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px" onclick="copyText('${esc(data.subLink)}')">📋 کپی لینک اشتراک</button>
      </div>
      <div style="background:rgba(59,130,246,.08);border:1px solid rgba(59,130,246,.2);border-radius:8px;padding:12px;font-size:12px;color:var(--text2)">
        💡 لینک اشتراک را در کلاینت‌های V2Ray/Xray/Sing-box اضافه کنید تا کانفیگ به‌طور خودکار به‌روز شود.
      </div>`;
    document.getElementById('configModal').style.display = 'flex';
  } catch(e) { toast('خطا در دریافت لینک: ' + e.message, 'error'); }
}

async function toggleConfig(id) {
  try {
    const data = await api('POST', '/api/configs/' + id + '/toggle');
    toast(data.enabled ? '✅ کانفیگ فعال شد' : '⏸️ کانفیگ غیرفعال شد', 'success');
    await loadConfigs();
    if (document.getElementById('page-dashboard').classList.contains('active')) loadDashboard();
  } catch(e) { toast('خطا: ' + e.message, 'error'); }
}

async function deleteConfig(id, name) {
  if (!confirm(`آیا مطمئن هستید که می‌خواهید "${name}" را حذف کنید؟`)) return;
  try {
    await api('DELETE', '/api/configs/' + id);
    toast('🗑️ کانفیگ حذف شد', 'success');
    allConfigs = allConfigs.filter(c => c.id !== id);
    renderConfigsTable(allConfigs);
    loadDashboard();
  } catch(e) { toast('خطا در حذف: ' + e.message, 'error'); }
}

// ============================================================
// CREATE CONFIG
// ============================================================
function selectProto(proto, el) {
  selectedProto = proto;
  document.querySelectorAll('.proto-option').forEach(e => e.classList.remove('selected'));
  el.classList.add('selected');
  renderProtoFields();
}

function renderProtoFields() {
  const container = document.getElementById('protoFields');
  const networkOpts = ['ws','grpc','tcp','http','h2'].map(n => `<option value="${n}">${n.toUpperCase()}</option>`).join('');
  let html = '';
  if (['vless','vmess','trojan'].includes(selectedProto)) {
    html = `
      <div class="two-col">
        <div class="field"><label>Network</label><select id="cfgNetwork">${networkOpts}</select></div>
        <div class="field"><label>Path</label><input type="text" id="cfgPath" value="/${selectedProto}" dir="ltr"/></div>
      </div>`;
    if (selectedProto === 'vless') {
      html += `<div class="field"><label>Flow (اختیاری)</label><select id="cfgFlow"><option value="">بدون flow</option><option value="xtls-rprx-vision">xtls-rprx-vision</option></select></div>`;
    }
  } else if (selectedProto === 'shadowsocks') {
    html = `<div class="field"><label>رمزنگاری</label><select id="cfgMethod">
      <option value="chacha20-ietf-poly1305">chacha20-ietf-poly1305</option>
      <option value="aes-256-gcm">aes-256-gcm</option>
      <option value="aes-128-gcm">aes-128-gcm</option>
      <option value="2022-blake3-aes-256-gcm">2022-blake3-aes-256-gcm</option>
    </select></div>`;
  } else if (selectedProto === 'hysteria2') {
    html = `<div class="two-col">
      <div class="field"><label>Obfs Type</label><select id="cfgObfs"><option value="salamander">salamander</option><option value="">بدون obfs</option></select></div>
      <div class="field"><label>پورت</label><input type="number" id="cfgPort" value="443" dir="ltr"/></div>
    </div>`;
  } else if (selectedProto === 'tuic') {
    html = `<div class="two-col">
      <div class="field"><label>Congestion</label><select id="cfgCongestion"><option value="bbr">BBR</option><option value="cubic">Cubic</option><option value="new_reno">New Reno</option></select></div>
      <div class="field"><label>پورت</label><input type="number" id="cfgPort2" value="443" dir="ltr"/></div>
    </div>`;
  }
  container.innerHTML = html;
}

async function createConfig() {
  const err = document.getElementById('createError');
  const suc = document.getElementById('createSuccess');
  err.style.display = 'none'; suc.style.display = 'none';
  const name = document.getElementById('cfgName').value.trim();
  if (!name) { showMsg(err, 'نام کانفیگ را وارد کنید'); return; }

  const body = {
    protocol: selectedProto,
    name,
    expireDays: parseInt(document.getElementById('cfgExpire').value) || 30,
    trafficGB: parseInt(document.getElementById('cfgTraffic').value) || 50,
    note: document.getElementById('cfgNote').value,
    email: document.getElementById('cfgEmail').value,
  };

  if (document.getElementById('cfgNetwork')) body.network = document.getElementById('cfgNetwork').value;
  if (document.getElementById('cfgPath')) body.path = document.getElementById('cfgPath').value;
  if (document.getElementById('cfgFlow')) body.flow = document.getElementById('cfgFlow').value;
  if (document.getElementById('cfgMethod')) body.method = document.getElementById('cfgMethod').value;
  if (document.getElementById('cfgObfs')) body.obfs = document.getElementById('cfgObfs').value;
  if (document.getElementById('cfgPort')) body.port = parseInt(document.getElementById('cfgPort').value);
  if (document.getElementById('cfgCongestion')) body.congestion = document.getElementById('cfgCongestion').value;

  try {
    const data = await api('POST', '/api/configs', body);
    showMsg(suc, '✅ کانفیگ با موفقیت ایجاد شد! نام: ' + data.config.name, true);
    document.getElementById('cfgName').value = '';
    toast('✅ کانفیگ ایجاد شد', 'success');
    allConfigs.unshift(data.config);
  } catch(e) { showMsg(err, 'خطا: ' + e.message); }
}

// ============================================================
// BULK CREATE
// ============================================================
async function bulkCreate() {
  const err = document.getElementById('bulkError');
  const suc = document.getElementById('bulkSuccess');
  err.style.display = 'none'; suc.style.display = 'none';
  const count = parseInt(document.getElementById('bulkCount').value) || 1;
  const proto = document.getElementById('bulkProto').value;
  const prefix = document.getElementById('bulkPrefix').value || proto;

  try {
    const data = await api('POST', '/api/configs/bulk', {
      count, protocol: proto, name: prefix,
      expireDays: parseInt(document.getElementById('bulkExpire').value) || 30,
      trafficGB: parseInt(document.getElementById('bulkTraffic').value) || 50,
    });
    showMsg(suc, `✅ ${data.configs.length} کانفیگ با موفقیت ایجاد شد`, true);
    document.getElementById('bulkResult').innerHTML = data.configs.map(c =>
      `<div style="font-size:12px;color:var(--text2);padding:4px 0;border-bottom:1px solid var(--border)">${c.name} — <span class="proto-badge proto-${c.protocol}">${c.protocol}</span></div>`
    ).join('');
    allConfigs = [...data.configs, ...allConfigs];
    toast(`✅ ${count} کانفیگ ایجاد شد`, 'success');
  } catch(e) { showMsg(err, 'خطا: ' + e.message); }
}

// ============================================================
// SETTINGS
// ============================================================
async function loadSettings() {
  try {
    const s = await api('GET', '/api/settings');
    document.getElementById('sDomain').value = s.domain || '';
    document.getElementById('sSiteName').value = s.siteName || '';
    document.getElementById('sTgToken').value = s.tgBotToken || '';
    document.getElementById('sTgAdmin').value = s.tgAdminId || '';
    document.getElementById('sExpire').value = s.defaultExpireDays || 30;
    document.getElementById('sTraffic').value = s.defaultTrafficGB || 50;
  } catch {}
}

async function saveSettings() {
  const msg = document.getElementById('settingsMsg');
  try {
    await api('POST', '/api/settings', {
      domain: document.getElementById('sDomain').value,
      siteName: document.getElementById('sSiteName').value,
      tgBotToken: document.getElementById('sTgToken').value,
      tgAdminId: document.getElementById('sTgAdmin').value,
      defaultExpireDays: parseInt(document.getElementById('sExpire').value),
      defaultTrafficGB: parseInt(document.getElementById('sTraffic').value),
    });
    showMsg(msg, '✅ تنظیمات ذخیره شد', true);
    toast('✅ تنظیمات ذخیره شد', 'success');
  } catch(e) { toast('خطا: ' + e.message, 'error'); }
}

// ============================================================
// CHANGE PASSWORD
// ============================================================
async function changePassword() {
  const err = document.getElementById('pwError');
  const suc = document.getElementById('pwSuccess');
  err.style.display='none'; suc.style.display='none';
  const oldPw = document.getElementById('pwOld').value;
  const newPw = document.getElementById('pwNew').value;
  const newPw2 = document.getElementById('pwNew2').value;
  if (newPw !== newPw2) { showMsg(err, 'رمزهای جدید یکسان نیستند'); return; }
  if (newPw.length < 6) { showMsg(err, 'رمز جدید باید حداقل ۶ کاراکتر باشد'); return; }
  try {
    await api('POST', '/api/change-password', { oldPassword: oldPw, newPassword: newPw });
    showMsg(suc, '✅ رمز عبور با موفقیت تغییر کرد', true);
    document.getElementById('pwOld').value = '';
    document.getElementById('pwNew').value = '';
    document.getElementById('pwNew2').value = '';
    toast('✅ رمز عبور تغییر کرد', 'success');
  } catch(e) { showMsg(err, 'خطا: ' + e.message); }
}

// ============================================================
// UTILS
// ============================================================
function showMsg(el, msg, isSuccess = false) {
  el.textContent = msg;
  el.style.display = 'block';
  el.className = isSuccess ? 'success-msg' : 'error-msg';
}

function toast(msg, type = 'info') {
  const container = document.getElementById('toastContainer');
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = msg;
  container.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

function esc(str) {
  return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#x27;');
}

function copyText(text) {
  navigator.clipboard.writeText(text).then(() => toast('📋 کپی شد', 'success'));
}

function closeModal(event) {
  if (event.target === document.getElementById('configModal')) {
    document.getElementById('configModal').style.display = 'none';
  }
}

// Start
init();
</script>
</body>
</html>`;
}
