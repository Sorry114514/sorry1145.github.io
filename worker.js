// 凯伊文件下载站 - Cloudflare Worker
// 作用：保管 B2 密钥和站主密码，给下载站页面签发上传/下载链接。
// 文件本体由浏览器直传 Backblaze B2，不经过 Worker（所以 450MB 也没问题）。
//
// 需要在 Cloudflare Worker 的 Settings -> Variables and Secrets 里设置：
//   B2_KEY_ID        B2 Application Key 的 keyID
//   B2_APP_KEY       B2 Application Key 的 applicationKey（设为 Secret）
//   B2_BUCKET        存储桶名字，如 kaiyi-files
//   B2_ENDPOINT      如 s3.us-west-004.backblazeb2.com（建桶后在桶详情里看）
//   B2_REGION        如 us-west-004（endpoint 中间那段）
//   ADMIN_PASSWORD   站主上传密码，自己定一个长的（设为 Secret）

const ALLOWED_ORIGIN = "https://sorry114514.github.io";
const MAX_FILE_BYTES = 450 * 1024 * 1024; // 站规：单文件不超过 450MB

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
    "Access-Control-Allow-Methods": "GET,POST,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type,X-Admin-Password",
  };
}
function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json", ...corsHeaders() },
  });
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function hmac(key, text) {
  const k = typeof key === "string" ? new TextEncoder().encode(key) : key;
  const cryptoKey = await crypto.subtle.importKey("raw", k, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, new TextEncoder().encode(text)));
}
function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// 生成 S3 预签名 URL（SigV4，query string 形式）
async function presign(env, method, key, expiresSeconds, extraQuery = {}) {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const region = env.B2_REGION;
  const service = "s3";
  const host = `${env.B2_BUCKET}.${env.B2_ENDPOINT}`;
  const canonicalUri = "/" + key.split("/").map(encodeURIComponent).join("/");

  const params = new URLSearchParams({
    "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
    "X-Amz-Credential": `${env.B2_KEY_ID}/${dateStamp}/${region}/${service}/aws4_request`,
    "X-Amz-Date": amzDate,
    "X-Amz-Expires": String(expiresSeconds),
    "X-Amz-SignedHeaders": "host",
    ...extraQuery,
  });
  const canonicalQuery = [...params.entries()]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join("&");

  const canonicalRequest = [method, canonicalUri, canonicalQuery, `host:${host}\n`, "host", "UNSIGNED-PAYLOAD"].join("\n");
  const scope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");

  let signingKey = await hmac("AWS4" + env.B2_APP_KEY, dateStamp);
  signingKey = await hmac(signingKey, region);
  signingKey = await hmac(signingKey, service);
  signingKey = await hmac(signingKey, "aws4_request");
  const signature = toHex(await hmac(signingKey, stringToSign));

  return `https://${host}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// 带签名的普通 S3 请求（列文件、删文件用）
async function s3Request(env, method, key, query = {}) {
  const url = await presign(env, method, key, 300, query);
  return fetch(url, { method });
}

// 给桶设置 CORS（允许下载站页面直传）。用 S3 PutBucketCors，SigV4 头签名。
async function putBucketCors(env) {
  const xml = `<?xml version="1.0" encoding="UTF-8"?><CORSConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><CORSRule><AllowedOrigin>https://sorry114514.github.io</AllowedOrigin><AllowedMethod>PUT</AllowedMethod><AllowedMethod>GET</AllowedMethod><AllowedMethod>HEAD</AllowedMethod><AllowedHeader>*</AllowedHeader><ExposeHeader>ETag</ExposeHeader><MaxAgeSeconds>3600</MaxAgeSeconds></CORSRule></CORSConfiguration>`;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  const region = env.B2_REGION;
  const host = `${env.B2_BUCKET}.${env.B2_ENDPOINT}`;
  const payloadHash = await sha256Hex(xml);
  const md5buf = await crypto.subtle.digest("MD5", new TextEncoder().encode(xml));
  const contentMd5 = btoa(String.fromCharCode(...new Uint8Array(md5buf)));
  const headers = {
    "content-md5": contentMd5,
    "content-type": "application/xml",
    host,
    "x-amz-content-sha256": payloadHash,
    "x-amz-date": amzDate,
  };
  const signedHeaders = Object.keys(headers).sort().join(";");
  const canonicalHeaders = Object.keys(headers).sort().map((k) => `${k}:${headers[k]}\n`).join("");
  const canonicalRequest = ["PUT", "/", "cors=", canonicalHeaders, signedHeaders, payloadHash].join("\n");
  const scope = `${dateStamp}/${region}/s3/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, scope, await sha256Hex(canonicalRequest)].join("\n");
  let signingKey = await hmac("AWS4" + env.B2_APP_KEY, dateStamp);
  signingKey = await hmac(signingKey, region);
  signingKey = await hmac(signingKey, "s3");
  signingKey = await hmac(signingKey, "aws4_request");
  const signature = toHex(await hmac(signingKey, stringToSign));
  const authorization = `AWS4-HMAC-SHA256 Credential=${env.B2_KEY_ID}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;
  return fetch(`https://${host}/?cors`, {
    method: "PUT",
    headers: { ...headers, authorization },
    body: xml,
  });
}

function checkAdmin(request, env) {
  const pw = request.headers.get("X-Admin-Password") || "";
  return env.ADMIN_PASSWORD && pw === env.ADMIN_PASSWORD;
}

// 文件名清洗：只留英文/数字/._-，中文等字符替换，避免 B2/浏览器出问题；
// 原始中文名通过页面单独保存展示名（存进文件名的前缀方案见页面代码）
function sanitizeName(name) {
  const dot = name.lastIndexOf(".");
  const ext = dot > 0 ? name.slice(dot).toLowerCase().replace(/[^a-z0-9.]/g, "") : "";
  let base = (dot > 0 ? name.slice(0, dot) : name)
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  if (!base) base = "file-" + Date.now();
  return base + ext;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders() });

    // 文件列表（公开）
    if (url.pathname === "/api/files" && request.method === "GET") {
      const res = await s3Request(env, "GET", "", { "list-type": "2", "max-keys": "1000" });
      if (!res.ok) return json({ error: "list_failed", status: res.status, detail: (await res.text()).slice(0, 500) }, 502);
      const xml = await res.text();
      const files = [];
      for (const m of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
        const block = m[1];
        const key = (block.match(/<Key>([^<]*)<\/Key>/) || [])[1] || "";
        const size = Number((block.match(/<Size>(\d+)<\/Size>/) || [])[1] || 0);
        const modified = (block.match(/<LastModified>([^<]*)<\/LastModified>/) || [])[1] || "";
        if (key) files.push({ key: decodeURIComponent(key), size, modified });
      }
      return json({ files });
    }

    // 下载：302 跳转到 B2 预签名链接（公开，有效期 1 小时）
    if (url.pathname === "/api/download" && request.method === "GET") {
      const key = url.searchParams.get("key") || "";
      if (!key) return json({ error: "missing_key" }, 400);
      const filename = key.split("/").pop();
      const signed = await presign(env, "GET", key, 3600, {
        "response-content-disposition": `attachment; filename="${filename}"`,
      });
      return Response.redirect(signed, 302);
    }

    // 申请上传链接（站主密码）
    if (url.pathname === "/api/presign-upload" && request.method === "POST") {
      if (!checkAdmin(request, env)) return json({ error: "bad_password" }, 401);
      const body = await request.json().catch(() => ({}));
      const name = sanitizeName(String(body.name || "file"));
      const size = Number(body.size || 0);
      if (!size || size > MAX_FILE_BYTES) return json({ error: "file_too_large", max: MAX_FILE_BYTES }, 400);
      const category = sanitizeName(String(body.category || "files")).replace(/\.[a-z0-9]+$/, "") || "files";
      const key = `${category}/${name}`;
      const uploadUrl = await presign(env, "PUT", key, 3600);
      return json({ uploadUrl, key });
    }

    // 删除文件（站主密码）
    if (url.pathname === "/api/delete" && request.method === "DELETE") {
      if (!checkAdmin(request, env)) return json({ error: "bad_password" }, 401);
      const key = url.searchParams.get("key") || "";
      if (!key) return json({ error: "missing_key" }, 400);
      const res = await s3Request(env, "DELETE", key);
      if (!res.ok && res.status !== 204) return json({ error: "delete_failed", status: res.status }, 502);
      return json({ ok: true });
    }

    // 设置桶 CORS（站主密码，修浏览器直传被拦）
    if (url.pathname === "/api/setup-cors" && request.method === "POST") {
      if (!checkAdmin(request, env)) return json({ error: "bad_password" }, 401);
      const res = await putBucketCors(env);
      const text = await res.text();
      return json({ ok: res.ok, status: res.status, detail: text.slice(0, 500) }, res.ok ? 200 : 502);
    }

    // 验证站主密码（页面解锁上传区用）
    if (url.pathname === "/api/check" && request.method === "POST") {
      return checkAdmin(request, env) ? json({ ok: true }) : json({ error: "bad_password" }, 401);
    }

    return json({ error: "not_found" }, 404);
  },
};
