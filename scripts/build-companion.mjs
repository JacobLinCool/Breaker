import { build } from "esbuild";
import { createHash } from "node:crypto";
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import sharp from "sharp";

const output = new URL("../dist/", import.meta.url);
await rm(output, { recursive: true, force: true });
await mkdir(output, { recursive: true });
await cp(new URL("../companion-static/", import.meta.url), output, { recursive: true });

await Promise.all([
  sharp(fileURLToPath(new URL("../companion-static/icon.svg", import.meta.url))).resize(192, 192).png().toFile(fileURLToPath(new URL("icon-192.png", output))),
  sharp(fileURLToPath(new URL("../companion-static/icon.svg", import.meta.url))).resize(512, 512).png().toFile(fileURLToPath(new URL("icon-512.png", output))),
  sharp(fileURLToPath(new URL("../companion-static/icon-maskable.svg", import.meta.url))).resize(512, 512).png().toFile(fileURLToPath(new URL("icon-maskable-512.png", output))),
  sharp(fileURLToPath(new URL("../companion-static/badge.svg", import.meta.url))).resize(96, 96).png().toFile(fileURLToPath(new URL("badge-96.png", output))),
]);

const commonBuild = {
  bundle: true,
  format: "esm",
  platform: "browser",
  target: ["es2022", "safari16.4", "chrome110", "firefox115"],
  outdir: fileURLToPath(output),
  sourcemap: false,
  minify: true,
  legalComments: "none",
  logLevel: "info",
};

await build({
  ...commonBuild,
  entryPoints: { app: fileURLToPath(new URL("../companion-src/app.ts", import.meta.url)) },
});

const shellFiles = ["index.html", "app.js", "style.css", "manifest.webmanifest", "icon.svg"];
const shellHash = createHash("sha256");
for (const file of shellFiles) shellHash.update(await readFile(new URL(file, output)));
const cacheName = `breaker-companion-${shellHash.digest("hex").slice(0, 16)}`;

await build({
  ...commonBuild,
  entryPoints: { sw: fileURLToPath(new URL("../companion-src/sw.ts", import.meta.url)) },
  define: { __BREAKER_CACHE_NAME__: JSON.stringify(cacheName) },
});
