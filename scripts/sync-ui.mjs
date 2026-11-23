// Copies the routes viewer from capi-core and loads the Tauri shim before the page's own scripts.
// The page stays byte-identical to the one the Python helper serves; only this one tag is added.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const source = process.env.CAPI_VIEWER_HTML
  ?? resolve(root, "../capi-core/tools/capi-routes-viewer.html");
const html = readFileSync(source, "utf8");
const marker = '<meta charset="utf-8">';
if (!html.includes(marker)) throw new Error(`${source}: no ${marker} to anchor the shim`);
writeFileSync(resolve(root, "ui/index.html"),
  html.replace(marker, `${marker}\n<script src="tauri-shim.js"></script>`));
console.log(`ui/index.html <- ${source}`);
