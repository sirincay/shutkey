function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// Sayt baglananda gosterilen sade qara 503 ekrani
export function renderLockdownHtml({
  reason = "Aktiv lisenziya tapilmadi.",
  host = "bilinmir",
  brand = "Shut Key",
  contactUrl = "",
  contactLabel = "Elaqe saxla",
  websiteUrl = "",
} = {}) {
  const safeReason = escapeHtml(reason);
  const safeHost = escapeHtml(host || "bilinmir");
  const safeBrand = escapeHtml(brand);
  const safeContactUrl = /^https?:\/\//i.test(contactUrl) ? escapeHtml(contactUrl) : "";
  const safeContactLabel = escapeHtml(contactLabel);
  const safeWebsiteUrl = /^https?:\/\//i.test(websiteUrl) ? escapeHtml(websiteUrl) : "";

  return `<!DOCTYPE html>
<html lang="az">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>503 — Lisenziya tesdiqlenmedi | ${safeBrand}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: #09090b;
      color: #fafafa;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif;
    }
    .box {
      width: 100%;
      max-width: 500px;
      background: #111113;
      border: 1px solid #27272a;
      border-radius: 10px;
      padding: 34px;
    }
    .top {
      display: flex;
      justify-content: space-between;
      align-items: center;
      padding-bottom: 18px;
      margin-bottom: 22px;
      border-bottom: 1px solid #27272a;
    }
    .brand { font-size: 14px; font-weight: 700; }
    .code {
      font-family: ui-monospace, monospace;
      font-size: 12px;
      color: #fca5a5;
      background: #1f1415;
      border: 1px solid #5c1f24;
      padding: 3px 8px;
      border-radius: 6px;
    }
    h1 { font-size: 21px; font-weight: 600; margin-bottom: 8px; }
    p { font-size: 14px; line-height: 1.6; color: #a1a1aa; margin-bottom: 22px; }
    .rows { border-top: 1px solid #27272a; border-bottom: 1px solid #27272a; margin-bottom: 22px; }
    .row { display: flex; justify-content: space-between; gap: 16px; padding: 10px 0; font-size: 13px; border-bottom: 1px solid #1e1e22; }
    .row:last-child { border-bottom: none; }
    .label { color: #71717a; }
    .val { color: #e4e4e7; text-align: right; word-break: break-word; }
    .mono { font-family: ui-monospace, monospace; font-size: 12.5px; }
    .actions { display: flex; gap: 10px; flex-wrap: wrap; }
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      height: 38px;
      padding: 0 16px;
      border-radius: 7px;
      font-size: 13.5px;
      font-weight: 500;
      text-decoration: none;
    }
    .primary { background: #fafafa; color: #09090b; }
    .secondary { background: #18181b; color: #fafafa; border: 1px solid #3f3f46; }
  </style>
</head>
<body>
  <main class="box">
    <div class="top">
      <div class="brand">${safeBrand}</div>
      <div class="code">HTTP 503</div>
    </div>
    <h1>Lisenziya tesdiqlenmedi</h1>
    <p>Bu sistem yalniz aktiv lisenziya acari ile isleyir. Girisi acmaq ucun sistem sahibi ile elaqe saxla.</p>
    <div class="rows">
      <div class="row"><span class="label">Sebeb</span><span class="val">${safeReason}</span></div>
      <div class="row"><span class="label">Host</span><span class="val mono">${safeHost}</span></div>
    </div>
    <div class="actions">
      ${safeContactUrl ? `<a class="btn primary" href="${safeContactUrl}" target="_blank" rel="noopener noreferrer">${safeContactLabel}</a>` : ""}
      ${safeWebsiteUrl ? `<a class="btn secondary" href="${safeWebsiteUrl}" target="_blank" rel="noopener noreferrer">Sayta kec</a>` : ""}
    </div>
  </main>
</body>
</html>`;
}
