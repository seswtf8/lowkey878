// ============================================================
// VPN Panel - Telegram Bot Worker
// Deploy این فایل جداگانه به عنوان یک Worker دیگر
// ============================================================

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === "/webhook" && request.method === "POST") {
      const update = await request.json();
      ctx.waitUntil(handleUpdate(update, env));
      return new Response("OK");
    }

    if (url.pathname === "/set-webhook") {
      const token = await getToken(env);
      if (!token) return new Response("Token not configured in KV", { status: 400 });
      const workerUrl = `https://${url.hostname}/webhook`;
      const res = await fetch(`https://api.telegram.org/bot${token}/setWebhook?url=${encodeURIComponent(workerUrl)}`);
      const data = await res.json();
      return new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json" } });
    }

    return new Response("VPN Telegram Bot Worker is running ✅");
  },
};

// ============================================================
// HELPERS
// ============================================================
async function getToken(env) {
  const s = await env.VPN_KV.get("settings");
  if (!s) return null;
  return JSON.parse(s).tgBotToken || null;
}

async function getAdminId(env) {
  const s = await env.VPN_KV.get("settings");
  if (!s) return null;
  return JSON.parse(s).tgAdminId || null;
}

async function sendMsg(token, chatId, text, opts = {}) {
  await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, text, parse_mode: "HTML", ...opts }),
  });
}

async function editMsg(token, chatId, messageId, text, opts = {}) {
  await fetch(`https://api.telegram.org/bot${token}/editMessageText`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ chat_id: chatId, message_id: messageId, text, parse_mode: "HTML", ...opts }),
  });
}

function isAdmin(userId, adminId) {
  return String(userId) === String(adminId);
}

// ============================================================
// MAIN UPDATE HANDLER
// ============================================================
async function handleUpdate(update, env) {
  const token = await getToken(env);
  if (!token) return;
  const adminId = await getAdminId(env);

  // Handle callback queries (inline buttons)
  if (update.callback_query) {
    await handleCallback(update.callback_query, env, token, adminId);
    return;
  }

  const msg = update.message;
  if (!msg || !msg.text) return;

  const chatId = msg.chat.id;
  const userId = msg.from.id;
  const text = msg.text.trim();

  // Auth check
  if (!isAdmin(userId, adminId)) {
    await sendMsg(token, chatId, "⛔️ شما دسترسی به این ربات ندارید.");
    return;
  }

  const parts = text.split(" ");
  const cmd = parts[0].toLowerCase();

  switch (cmd) {
    case "/start":
      await handleStart(token, chatId);
      break;
    case "/help":
      await handleHelp(token, chatId);
      break;
    case "/stats":
      await handleStats(token, chatId, env);
      break;
    case "/list":
      await handleList(token, chatId, env, parts[1]);
      break;
    case "/new":
      await handleNew(token, chatId, env, parts);
      break;
    case "/get":
      await handleGet(token, chatId, env, parts[1]);
      break;
    case "/del":
      await handleDel(token, chatId, env, parts[1]);
      break;
    case "/enable":
      await handleToggle(token, chatId, env, parts[1], true);
      break;
    case "/disable":
      await handleToggle(token, chatId, env, parts[1], false);
      break;
    case "/search":
      await handleSearch(token, chatId, env, parts.slice(1).join(" "));
      break;
    case "/bulk":
      await handleBulk(token, chatId, env, parts);
      break;
    case "/info":
      await handleInfo(token, chatId, env, parts[1]);
      break;
    case "/expired":
      await handleExpired(token, chatId, env);
      break;
    default:
      await sendMsg(token, chatId, "❓ دستور نامشخص. برای راهنما /help بفرستید.");
  }
}

// ============================================================
// COMMAND HANDLERS
// ============================================================
async function handleStart(token, chatId) {
  const text = `🛡️ <b>VPN Panel Bot</b>

سلام! به ربات مدیریت VPN خوش آمدید.

📋 <b>دستورات اصلی:</b>

🔑 <b>کانفیگ‌ها:</b>
/new vless [نام] — کانفیگ VLESS جدید
/new vmess [نام] — کانفیگ VMess جدید
/new trojan [نام] — کانفیگ Trojan جدید
/new ss [نام] — کانفیگ Shadowsocks جدید
/new hy2 [نام] — کانفیگ Hysteria2 جدید
/new tuic [نام] — کانفیگ TUIC جدید

📋 <b>مدیریت:</b>
/list — لیست همه کانفیگ‌ها
/get [id] — دریافت لینک کانفیگ
/del [id] — حذف کانفیگ
/info [id] — اطلاعات کامل کانفیگ
/search [نام] — جستجو

📊 <b>آمار:</b>
/stats — آمار کلی
/expired — کانفیگ‌های منقضی

⚙️ <b>گروهی:</b>
/bulk vless 5 user — ۵ کانفیگ VLESS با پیشوند user`;

  await sendMsg(token, chatId, text, {
    reply_markup: {
      inline_keyboard: [
        [{ text: "📊 آمار", callback_data: "stats" }, { text: "📋 لیست", callback_data: "list" }],
        [{ text: "➕ کانفیگ جدید", callback_data: "menu_new" }],
      ],
    },
  });
}

async function handleHelp(token, chatId) {
  await handleStart(token, chatId);
}

async function handleStats(token, chatId, env) {
  const configs = await listAllConfigs(env);
  const active = configs.filter(c => c.enabled && new Date(c.expireDate) > new Date());
  const expired = configs.filter(c => new Date(c.expireDate) <= new Date());
  const disabled = configs.filter(c => !c.enabled);

  const protos = {};
  configs.forEach(c => { protos[c.protocol] = (protos[c.protocol] || 0) + 1; });
  const protoText = Object.entries(protos).map(([k, v]) => `  • ${k.toUpperCase()}: ${v}`).join("\n");

  await sendMsg(token, chatId, `📊 <b>آمار پنل</b>

🔑 کل کانفیگ‌ها: <b>${configs.length}</b>
✅ فعال: <b>${active.length}</b>
⏰ منقضی: <b>${expired.length}</b>
🚫 غیرفعال: <b>${disabled.length}</b>

📡 <b>پروتکل‌ها:</b>
${protoText || "  هنوز کانفیگی نیست"}`, {
    reply_markup: {
      inline_keyboard: [[
        { text: "🔄 به‌روزرسانی", callback_data: "stats" },
        { text: "📋 لیست", callback_data: "list" },
      ]],
    },
  });
}

async function handleList(token, chatId, env, filter) {
  let configs = await listAllConfigs(env);
  if (filter) configs = configs.filter(c => c.protocol === filter.toLowerCase());

  if (!configs.length) {
    await sendMsg(token, chatId, "📭 هیچ کانفیگی یافت نشد.");
    return;
  }

  const chunks = chunkArray(configs, 10);
  for (const chunk of chunks.slice(0, 3)) { // max 3 pages
    const lines = chunk.map(c => {
      const exp = new Date(c.expireDate);
      const days = Math.floor((exp - Date.now()) / 86400000);
      const status = !c.enabled ? "🚫" : days < 0 ? "⏰" : "✅";
      return `${status} <code>${c.id}</code> | <b>${escHtml(c.name)}</b> | ${c.protocol.toUpperCase()} | ${days < 0 ? "منقضی" : days + "روز"}`;
    });
    await sendMsg(token, chatId, `📋 <b>کانفیگ‌ها (${configs.length} عدد)</b>\n\n${lines.join("\n")}\n\n💡 برای دریافت لینک: <code>/get [id]</code>`);
  }

  if (chunks.length > 3) {
    await sendMsg(token, chatId, `⚠️ تعداد زیاد. فقط ۳۰ کانفیگ اول نمایش داده شد.`);
  }
}

async function handleNew(token, chatId, env, parts) {
  const protoMap = { vless: "vless", vmess: "vmess", trojan: "trojan", ss: "shadowsocks", hy2: "hysteria2", tuic: "tuic" };
  const protoKey = parts[1]?.toLowerCase();
  const protocol = protoMap[protoKey];

  if (!protocol) {
    await sendMsg(token, chatId, `❌ پروتکل نامشخص!\n\nپروتکل‌های معتبر:\n• vless, vmess, trojan\n• ss, hy2, tuic`);
    return;
  }

  const name = parts.slice(2).join(" ") || `${protocol}-${Date.now().toString(36)}`;
  const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
  const counter = parseInt(await env.VPN_KV.get("configs_counter") || "0") + 1;
  await env.VPN_KV.put("configs_counter", counter.toString());

  const config = await createConfig({ protocol, name, expireDays: settings.defaultExpireDays || 30, trafficGB: settings.defaultTrafficGB || 50 }, settings, counter);
  await env.VPN_KV.put("config_" + config.id, JSON.stringify(config));

  const link = generateConfigLink(config, settings.domain || "your-domain.workers.dev");
  const subLink = `https://${settings.domain || "your-domain.workers.dev"}/sub/${config.id}`;

  await sendMsg(token, chatId, `✅ <b>کانفیگ ایجاد شد!</b>

📛 نام: <b>${escHtml(config.name)}</b>
🔌 پروتکل: <b>${config.protocol.toUpperCase()}</b>
🆔 ID: <code>${config.id}</code>
📅 انقضا: ${config.expireDays || 30} روز
📊 ترافیک: ${config.trafficGB} GB

🔗 <b>لینک اتصال:</b>
<code>${escHtml(link)}</code>

📡 <b>لینک اشتراک:</b>
<code>${escHtml(subLink)}</code>`, {
    reply_markup: {
      inline_keyboard: [
        [{ text: "📋 کپی لینک", callback_data: `copy_${config.id}` }],
        [{ text: "🗑️ حذف", callback_data: `del_${config.id}` }, { text: "⏸️ غیرفعال", callback_data: `disable_${config.id}` }],
      ],
    },
  });
}

async function handleGet(token, chatId, env, id) {
  if (!id) { await sendMsg(token, chatId, "❌ ID کانفیگ را وارد کنید: /get [id]"); return; }
  const raw = await env.VPN_KV.get("config_" + id);
  if (!raw) { await sendMsg(token, chatId, "❌ کانفیگ یافت نشد."); return; }
  const config = JSON.parse(raw);
  const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
  const domain = settings.domain || "your-domain.workers.dev";
  const link = generateConfigLink(config, domain);
  const subLink = `https://${domain}/sub/${config.id}`;

  const exp = new Date(config.expireDate);
  const days = Math.floor((exp - Date.now()) / 86400000);

  await sendMsg(token, chatId, `🔑 <b>${escHtml(config.name)}</b>
🔌 ${config.protocol.toUpperCase()} | ${config.enabled ? "✅ فعال" : "🚫 غیرفعال"} | ${days < 0 ? "⏰ منقضی" : days + " روز مانده"}

🔗 <b>لینک:</b>
<code>${escHtml(link)}</code>

📡 <b>اشتراک:</b>
<code>${escHtml(subLink)}</code>`, {
    reply_markup: {
      inline_keyboard: [
        [{ text: config.enabled ? "⏸️ غیرفعال" : "▶️ فعال", callback_data: `toggle_${config.id}` },
         { text: "🗑️ حذف", callback_data: `del_${config.id}` }],
      ],
    },
  });
}

async function handleInfo(token, chatId, env, id) {
  if (!id) { await sendMsg(token, chatId, "❌ ID کانفیگ را وارد کنید: /info [id]"); return; }
  const raw = await env.VPN_KV.get("config_" + id);
  if (!raw) { await sendMsg(token, chatId, "❌ کانفیگ یافت نشد."); return; }
  const c = JSON.parse(raw);
  const exp = new Date(c.expireDate);
  const days = Math.floor((exp - Date.now()) / 86400000);

  const details = Object.entries({
    "ID": c.id,
    "نام": c.name,
    "پروتکل": c.protocol.toUpperCase(),
    "UUID/رمز": c.uuid || c.password || "-",
    "هاست": c.host || "-",
    "پورت": c.port || 443,
    "Network": c.network || "-",
    "Path": c.path || "-",
    "وضعیت": c.enabled ? "✅ فعال" : "🚫 غیرفعال",
    "انقضا": days < 0 ? "⏰ منقضی" : days + " روز مانده",
    "ترافیک": c.trafficGB + " GB",
    "ایجاد": new Date(c.createdAt).toLocaleDateString("fa-IR"),
  }).map(([k, v]) => `  • ${k}: <code>${escHtml(String(v))}</code>`).join("\n");

  await sendMsg(token, chatId, `📋 <b>اطلاعات کامل کانفیگ</b>\n\n${details}`);
}

async function handleDel(token, chatId, env, id) {
  if (!id) { await sendMsg(token, chatId, "❌ ID کانفیگ را وارد کنید: /del [id]"); return; }
  const raw = await env.VPN_KV.get("config_" + id);
  if (!raw) { await sendMsg(token, chatId, "❌ کانفیگ یافت نشد."); return; }
  const config = JSON.parse(raw);
  await sendMsg(token, chatId, `⚠️ آیا مطمئنید که می‌خواهید <b>${escHtml(config.name)}</b> را حذف کنید؟`, {
    reply_markup: {
      inline_keyboard: [[
        { text: "✅ بله، حذف شود", callback_data: `confirm_del_${id}` },
        { text: "❌ خیر", callback_data: "cancel" },
      ]],
    },
  });
}

async function handleToggle(token, chatId, env, id, enable) {
  if (!id) { await sendMsg(token, chatId, "❌ ID کانفیگ را وارد کنید"); return; }
  const raw = await env.VPN_KV.get("config_" + id);
  if (!raw) { await sendMsg(token, chatId, "❌ کانفیگ یافت نشد."); return; }
  const config = JSON.parse(raw);
  config.enabled = enable;
  config.updatedAt = new Date().toISOString();
  await env.VPN_KV.put("config_" + id, JSON.stringify(config));
  await sendMsg(token, chatId, `${enable ? "✅ فعال شد" : "⏸️ غیرفعال شد"}: <b>${escHtml(config.name)}</b>`);
}

async function handleSearch(token, chatId, env, query) {
  if (!query) { await sendMsg(token, chatId, "❌ عبارت جستجو را وارد کنید: /search [نام]"); return; }
  const configs = await listAllConfigs(env);
  const found = configs.filter(c => c.name.toLowerCase().includes(query.toLowerCase()) || (c.uuid||'').toLowerCase().includes(query.toLowerCase()));
  if (!found.length) { await sendMsg(token, chatId, `🔍 نتیجه‌ای برای "${escHtml(query)}" یافت نشد.`); return; }
  const lines = found.slice(0, 15).map(c => {
    const days = Math.floor((new Date(c.expireDate) - Date.now()) / 86400000);
    return `• <code>${c.id}</code> | <b>${escHtml(c.name)}</b> | ${c.protocol.toUpperCase()} | ${days < 0 ? "منقضی" : days + "روز"}`;
  });
  await sendMsg(token, chatId, `🔍 نتایج جستجو برای "<b>${escHtml(query)}</b>": ${found.length} مورد\n\n${lines.join("\n")}`);
}

async function handleBulk(token, chatId, env, parts) {
  const protoMap = { vless: "vless", vmess: "vmess", trojan: "trojan", ss: "shadowsocks", hy2: "hysteria2", tuic: "tuic" };
  const protocol = protoMap[parts[1]?.toLowerCase()];
  const count = Math.min(parseInt(parts[2]) || 1, 10);
  const prefix = parts[3] || protocol;

  if (!protocol) { await sendMsg(token, chatId, "❌ فرمت: /bulk [proto] [count] [prefix]\nمثال: /bulk vless 5 user"); return; }

  const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
  const created = [];
  for (let i = 0; i < count; i++) {
    const counter = parseInt(await env.VPN_KV.get("configs_counter") || "0") + 1;
    await env.VPN_KV.put("configs_counter", counter.toString());
    const config = await createConfig({ protocol, name: `${prefix}-${counter}`, expireDays: settings.defaultExpireDays || 30, trafficGB: settings.defaultTrafficGB || 50 }, settings, counter);
    await env.VPN_KV.put("config_" + config.id, JSON.stringify(config));
    created.push(config);
  }

  const domain = settings.domain || "your-domain.workers.dev";
  const lines = created.map(c => {
    const link = generateConfigLink(c, domain);
    return `✅ <b>${escHtml(c.name)}</b>\n<code>${escHtml(link)}</code>`;
  });
  await sendMsg(token, chatId, `📦 <b>${count} کانفیگ ${protocol.toUpperCase()} ایجاد شد:</b>\n\n${lines.join("\n\n")}`);
}

async function handleExpired(token, chatId, env) {
  const configs = await listAllConfigs(env);
  const expired = configs.filter(c => new Date(c.expireDate) <= new Date());
  if (!expired.length) { await sendMsg(token, chatId, "✅ هیچ کانفیگ منقضی‌ای وجود ندارد."); return; }
  const lines = expired.map(c => `⏰ <code>${c.id}</code> | <b>${escHtml(c.name)}</b>`);
  await sendMsg(token, chatId, `⏰ <b>کانفیگ‌های منقضی (${expired.length}):</b>\n\n${lines.join("\n")}`, {
    reply_markup: {
      inline_keyboard: [[{ text: "🗑️ حذف همه منقضی‌ها", callback_data: "del_all_expired" }]],
    },
  });
}

// ============================================================
// CALLBACK HANDLER
// ============================================================
async function handleCallback(cb, env, token, adminId) {
  const chatId = cb.message.chat.id;
  const data = cb.data;

  // Answer callback
  await fetch(`https://api.telegram.org/bot${token}/answerCallbackQuery`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ callback_query_id: cb.id }),
  });

  if (!isAdmin(cb.from.id, adminId)) return;

  if (data === "stats") { await handleStats(token, chatId, env); return; }
  if (data === "list") { await handleList(token, chatId, env); return; }
  if (data === "cancel") { await sendMsg(token, chatId, "❌ لغو شد."); return; }

  if (data === "menu_new") {
    await sendMsg(token, chatId, "➕ <b>انتخاب پروتکل:</b>", {
      reply_markup: {
        inline_keyboard: [
          [{ text: "⚡ VLESS", callback_data: "quick_new_vless" }, { text: "🔮 VMess", callback_data: "quick_new_vmess" }],
          [{ text: "🐴 Trojan", callback_data: "quick_new_trojan" }, { text: "🌑 Shadowsocks", callback_data: "quick_new_ss" }],
          [{ text: "🚀 Hysteria2", callback_data: "quick_new_hy2" }, { text: "💡 TUIC", callback_data: "quick_new_tuic" }],
        ],
      },
    });
    return;
  }

  if (data.startsWith("quick_new_")) {
    const protoKey = data.replace("quick_new_", "");
    await handleNew(token, chatId, env, ["/new", protoKey]);
    return;
  }

  if (data.startsWith("toggle_")) {
    const id = data.replace("toggle_", "");
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) { await sendMsg(token, chatId, "❌ کانفیگ یافت نشد."); return; }
    const config = JSON.parse(raw);
    config.enabled = !config.enabled;
    config.updatedAt = new Date().toISOString();
    await env.VPN_KV.put("config_" + id, JSON.stringify(config));
    await sendMsg(token, chatId, `${config.enabled ? "✅ فعال شد" : "⏸️ غیرفعال شد"}: <b>${escHtml(config.name)}</b>`);
    return;
  }

  if (data.startsWith("del_") && !data.startsWith("del_all")) {
    await handleDel(token, chatId, env, data.replace("del_", ""));
    return;
  }

  if (data.startsWith("confirm_del_")) {
    const id = data.replace("confirm_del_", "");
    const raw = await env.VPN_KV.get("config_" + id);
    if (raw) {
      const config = JSON.parse(raw);
      await env.VPN_KV.delete("config_" + id);
      await sendMsg(token, chatId, `🗑️ کانفیگ <b>${escHtml(config.name)}</b> حذف شد.`);
    }
    return;
  }

  if (data === "del_all_expired") {
    const configs = await listAllConfigs(env);
    const expired = configs.filter(c => new Date(c.expireDate) <= new Date());
    for (const c of expired) await env.VPN_KV.delete("config_" + c.id);
    await sendMsg(token, chatId, `🗑️ <b>${expired.length}</b> کانفیگ منقضی حذف شد.`);
    return;
  }

  if (data.startsWith("copy_")) {
    const id = data.replace("copy_", "");
    const raw = await env.VPN_KV.get("config_" + id);
    if (!raw) return;
    const config = JSON.parse(raw);
    const settings = JSON.parse(await env.VPN_KV.get("settings") || "{}");
    const link = generateConfigLink(config, settings.domain || "your-domain.workers.dev");
    await sendMsg(token, chatId, `🔗 <b>لینک ${escHtml(config.name)}:</b>\n\n<code>${escHtml(link)}</code>`);
    return;
  }

  if (data.startsWith("disable_")) {
    const id = data.replace("disable_", "");
    await handleToggle(token, chatId, env, id, false);
    return;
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
// CONFIG CREATOR (same as main worker)
// ============================================================
async function createConfig(body, settings, counter) {
  const id = generateID();
  const uuid = generateUUID();
  const now = new Date();
  const expireDate = new Date(now);
  expireDate.setDate(expireDate.getDate() + (body.expireDays || 30));
  const domain = settings.domain || "your-domain.workers.dev";

  const base = {
    id, uuid,
    name: body.name || `config-${counter}`,
    protocol: body.protocol || "vless",
    enabled: true,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    expireDate: expireDate.toISOString(),
    trafficGB: body.trafficGB || 50,
    usedTrafficBytes: 0,
    note: body.note || "",
    email: `user${counter}@vpn.local`,
    counter,
  };

  switch (body.protocol) {
    case "vmess": return { ...base, protocol: "vmess", network: "ws", security: "tls", host: domain, path: "/vmess", port: 443, alterId: 0, encryption: "auto" };
    case "trojan": return { ...base, protocol: "trojan", network: "ws", security: "tls", host: domain, path: "/trojan", port: 443, password: uuid };
    case "shadowsocks": return { ...base, protocol: "shadowsocks", method: "chacha20-ietf-poly1305", password: generatePassword(16), host: domain, port: 443 };
    case "hysteria2": return { ...base, protocol: "hysteria2", password: generatePassword(20), host: domain, port: 443, obfs: "salamander", obfsPassword: generatePassword(16), sni: domain };
    case "tuic": return { ...base, protocol: "tuic", password: generatePassword(16), host: domain, port: 443, congestion: "bbr", udpRelayMode: "native", alpn: "h3", sni: domain };
    default: return { ...base, protocol: "vless", network: "ws", security: "tls", host: domain, path: "/vless", port: 443, encryption: "none" };
  }
}

function generateConfigLink(config, domain) {
  switch (config.protocol) {
    case "vless": {
      const params = new URLSearchParams({ type: config.network || "ws", security: "tls", host: config.host || domain, path: config.path || "/vless", sni: config.host || domain, fp: "chrome" });
      return `vless://${config.uuid}@${domain}:443?${params}#${encodeURIComponent(config.name)}`;
    }
    case "vmess": {
      const obj = { v:"2", ps:config.name, add:domain, port:443, id:config.uuid, aid:0, scy:"auto", net:"ws", type:"none", host:config.host||domain, path:config.path||"/vmess", tls:"tls", sni:config.host||domain, fp:"chrome", alpn:"" };
      return `vmess://${btoa(JSON.stringify(obj))}`;
    }
    case "trojan": {
      const params = new URLSearchParams({ type:"ws", security:"tls", host:config.host||domain, path:config.path||"/trojan", sni:config.host||domain, fp:"chrome" });
      return `trojan://${config.password||config.uuid}@${domain}:443?${params}#${encodeURIComponent(config.name)}`;
    }
    case "shadowsocks": {
      const userInfo = btoa(`${config.method}:${config.password}`);
      return `ss://${userInfo}@${domain}:${config.port||443}#${encodeURIComponent(config.name)}`;
    }
    case "hysteria2": {
      const params = new URLSearchParams({ sni:config.sni||domain, obfs:config.obfs||"salamander", "obfs-password":config.obfsPassword||"" });
      return `hysteria2://${config.password}@${domain}:${config.port||443}?${params}#${encodeURIComponent(config.name)}`;
    }
    case "tuic": {
      const params = new URLSearchParams({ congestion_control:config.congestion||"bbr", udp_relay_mode:"native", alpn:"h3", sni:config.sni||domain });
      return `tuic://${config.uuid}:${config.password}@${domain}:${config.port||443}?${params}#${encodeURIComponent(config.name)}`;
    }
    default: return "";
  }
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
  let r = "";
  for (let i = 0; i < len; i++) r += chars[Math.floor(Math.random() * chars.length)];
  return r;
}

function escHtml(str) {
  return String(str || "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

function chunkArray(arr, size) {
  const chunks = [];
  for (let i = 0; i < arr.length; i += size) chunks.push(arr.slice(i, i + size));
  return chunks;
}
