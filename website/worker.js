import INDEX_HTML from "./index.html";

const SITE_ORIGIN = "https://cloakvault.andacbasaran.com";
const GITHUB_REPO = "Andacbasaran/CloakVault";
const GITHUB_BRANCH = "main";
const APP_VERSION = "2.0.0";
const RELEASES_FALLBACK_URL = `https://github.com/${GITHUB_REPO}/releases/latest`;

let cachedReleaseAssets = null;
let cachedReleaseAtMs = 0;
const RELEASE_CACHE_TTL_MS = 5 * 60 * 1000;

const STATIC_ROUTES = {
  "/assets/ui_preview.png": { repoPath: "/assets/ui_preview.png", contentType: "image/png" },
  "/assets/benchmark_chart.png": { repoPath: "/assets/benchmark_chart.png", contentType: "image/png" },
  "/assets/app_icon.png": { repoPath: "/assets/app_icon.png", contentType: "image/png" },
  "/assets/app_icon.ico": { repoPath: "/assets/app_icon.ico", contentType: "image/x-icon" },
  "/favicon.ico": { repoPath: "/assets/app_icon.ico", contentType: "image/x-icon" },
};

function githubApiHeaders(env, accept) {
  const headers = {
    Accept: accept,
    "User-Agent": "CloakVault-Cloudflare-Worker",
  };
  if (env && typeof env.GITHUB_TOKEN === "string" && env.GITHUB_TOKEN.trim()) {
    headers.Authorization = `Bearer ${env.GITHUB_TOKEN.trim()}`;
  }
  return headers;
}

function versionedDownloadFallbacks() {
  const base = `https://github.com/${GITHUB_REPO}/releases/download/v${APP_VERSION}`;
  return {
    windowsExeUrl: `${base}/CloakVault-v${APP_VERSION}-Windows-x64.exe`,
    windowsZipUrl: `${base}/CloakVault-v${APP_VERSION}-Windows-x64.zip`,
    macosUrl: `${base}/CloakVault-v${APP_VERSION}-macOS-arm64.tar.gz`,
    linuxUrl: `${base}/CloakVault-v${APP_VERSION}-Linux-x86_64.tar.gz`,
    wheelUrl: `${base}/cloakvault-${APP_VERSION}-py3-none-any.whl`,
  };
}

async function getLatestReleaseAssetUrls(env) {
  const now = Date.now();
  if (cachedReleaseAssets && now - cachedReleaseAtMs < RELEASE_CACHE_TTL_MS) {
    return cachedReleaseAssets;
  }
  const result = versionedDownloadFallbacks();
  try {
    const resp = await fetch(`https://api.github.com/repos/${GITHUB_REPO}/releases/latest`, {
      headers: githubApiHeaders(env, "application/vnd.github+json"),
      cf: { cacheEverything: true, cacheTtl: 300 },
    });
    if (resp.ok) {
      const release = await resp.json();
      const assets = Array.isArray(release?.assets) ? release.assets : [];
      const winExe = assets.find((a) => /\.exe$/i.test(a?.name || ""));
      const winZip = assets.find((a) => /Windows.*\.zip$/i.test(a?.name || ""));
      const macTar = assets.find((a) => /macOS.*\.tar\.gz$/i.test(a?.name || ""));
      const linuxTar = assets.find((a) => /Linux.*\.tar\.gz$/i.test(a?.name || ""));
      const wheel = assets.find((a) => /\.whl$/i.test(a?.name || ""));

      if (winExe?.browser_download_url) result.windowsExeUrl = winExe.browser_download_url;
      if (winZip?.browser_download_url) result.windowsZipUrl = winZip.browser_download_url;
      if (macTar?.browser_download_url) result.macosUrl = macTar.browser_download_url;
      if (linuxTar?.browser_download_url) result.linuxUrl = linuxTar.browser_download_url;
      if (wheel?.browser_download_url) result.wheelUrl = wheel.browser_download_url;
      cachedReleaseAssets = result;
      cachedReleaseAtMs = now;
    }
  } catch (_) {
    // Keep deterministic fallback URLs
  }
  return result;
}

function withSecurityHeaders(headersInit = {}) {
  const headers = new Headers(headersInit);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("X-Frame-Options", "SAMEORIGIN");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  return headers;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/" || path === "/index.html") {
      return new Response(INDEX_HTML, {
        headers: withSecurityHeaders({
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        }),
      });
    }

    if (STATIC_ROUTES[path]) {
      const route = STATIC_ROUTES[path];
      const rawUrl = `https://raw.githubusercontent.com/${GITHUB_REPO}/${GITHUB_BRANCH}${route.repoPath}`;
      const upstream = await fetch(rawUrl, { cf: { cacheEverything: true, cacheTtl: 3600 } });
      if (upstream.ok) {
        return new Response(upstream.body, {
          headers: withSecurityHeaders({
            "Content-Type": route.contentType,
            "Cache-Control": "public, max-age=3600",
          }),
        });
      }
    }

    if (path === "/robots.txt") {
      return new Response(`User-agent: *\nAllow: /\nSitemap: ${SITE_ORIGIN}/sitemap.xml\n`, {
        headers: withSecurityHeaders({ "Content-Type": "text/plain; charset=utf-8" }),
      });
    }

    if (path === "/sitemap.xml") {
      const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${SITE_ORIGIN}/</loc></url></urlset>`;
      return new Response(xml, {
        headers: withSecurityHeaders({ "Content-Type": "application/xml; charset=utf-8" }),
      });
    }

    if (path.startsWith("/downloads/")) {
      const assets = await getLatestReleaseAssetUrls(env);
      const map = {
        "/downloads/CloakVault.exe": assets.windowsExeUrl,
        "/downloads/CloakVault-Windows.zip": assets.windowsZipUrl,
        "/downloads/CloakVault-macOS.tar.gz": assets.macosUrl,
        "/downloads/CloakVault-Linux.tar.gz": assets.linuxUrl,
        "/downloads/cloakvault.whl": assets.wheelUrl,
      };
      const target = map[path] || RELEASES_FALLBACK_URL;
      return Response.redirect(target, 302);
    }

    return new Response("Not Found", { status: 404, headers: withSecurityHeaders() });
  },
};
