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

page.on("console", (m) => console.log(m.text()));
page.on("pageerror", (e) => console.error("PAGE ERROR:", e.message));

await page.addInitScript((env) => {
  globalThis.process = { env };
}, {
  PROXY_URL: process.env.PROXY_URL || "ws://localhost:3100",
  ECHO_PORT: process.env.ECHO_PORT || "7777",
  REDIS_PORT: process.env.REDIS_PORT || "6379",
  SMTP_PORT: process.env.SMTP_PORT || "3025",
  POP3_PORT: process.env.POP3_PORT || "3110",
  MYSQL_PORT: process.env.MYSQL_PORT || "3306",
  MYSQL_PASSWORD: process.env.MYSQL_PASSWORD || "testpass",
  MYSQL_DATABASE: process.env.MYSQL_DATABASE || "testdb",
  PG_PORT: process.env.PG_PORT || "5432",
  PG_PASSWORD: process.env.PG_PASSWORD || "testpass",
  PG_DATABASE: process.env.PG_DATABASE || "testdb",
  MONGO_PORT: process.env.MONGO_PORT || "27017",
  MONGO_USER: process.env.MONGO_USER || "mongoadmin",
  MONGO_PASSWORD: process.env.MONGO_PASSWORD || "testpass",
  SSH_PORT: process.env.SSH_PORT || "2222",
  SSH_USER: process.env.SSH_USER || "root",
  SSH_PASS: process.env.SSH_PASS || "testpass",
});

await page.goto(url);
await page.waitForFunction(() => window.TESTS_DONE, { timeout: 120000 });
const failures = await page.evaluate(() => window.TEST_FAILED);

await browser.close();
server.close();

console.log(failures > 0 ? `\nEXIT: ${failures} failure(s)` : "\nEXIT: all passed");
process.exit(failures > 0 ? 1 : 0);
