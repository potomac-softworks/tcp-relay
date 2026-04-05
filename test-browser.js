/**
 * Headless browser test runner using Playwright.
 *
 * Usage: node test-browser.js [dir]
 *
 * Serves [dir] (default: script's own directory) as static files,
 * then loads index.html in headless Chromium.
 *
 * The HTML page must set window.TESTS_DONE = true when finished,
 * and window.TEST_FAILED to the number of failures.
 * All browser console.log output is forwarded to stdout.
 */
import { chromium } from "playwright";
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, resolve, extname } from "node:path";
import { getTestEnv } from "./lib/test-env.js";

const root = resolve(process.argv[2] || dirname(fileURLToPath(import.meta.url)));

const mime = { ".html": "text/html", ".js": "application/javascript", ".css": "text/css", ".json": "application/json" };
const server = createServer(async (req, res) => {
  const path = resolve(root, "." + (req.url === "/" ? "/index.html" : req.url));
  if (!path.startsWith(root)) return res.writeHead(403).end();
  try {
    const body = await readFile(path);
    res.writeHead(200, { "content-type": mime[extname(path)] || "application/octet-stream" });
    res.end(body);
  } catch {
    res.writeHead(404).end();
  }
});
await new Promise((r) => server.listen(0, r));
const port = server.address().port;
const url = `http://localhost:${port}`;

console.log(`\nBrowser tests: ${root}`);
console.log(`Loading: ${url}\n`);

const browser = await chromium.launch();
const page = await browser.newPage();
const env = getTestEnv();

page.on("console", (m) => console.log(m.text()));
page.on("pageerror", (e) => console.error("PAGE ERROR:", e.message));

await page.addInitScript((env) => {
  globalThis.process = { env };
}, env);

await page.goto(url);
await page.waitForFunction(() => window.TESTS_DONE, { timeout: 120000 });
const failures = await page.evaluate(() => window.TEST_FAILED);

await browser.close();
server.close();

console.log(failures > 0 ? `\nEXIT: ${failures} failure(s)` : "\nEXIT: all passed");
process.exit(failures > 0 ? 1 : 0);
