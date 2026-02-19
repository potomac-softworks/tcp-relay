import { test } from "node:test";
import assert from "node:assert";
import { TelnetClient } from "./clients/telnet.js";
import { RedisClient } from "./clients/redis.js";
import { SmtpClient } from "./clients/smtp.js";
import { Pop3Client } from "./clients/pop3.js";
import { MysqlClient } from "./clients/mysql.js";
import { PostgresClient } from "./clients/postgres.js";
import { DnsClient } from "./clients/dns.js";
import { MongoClient } from "./clients/mongodb.js";
import { SSHClient } from "./clients/ssh.js";

const PROXY = process.env.PROXY_URL || "ws://localhost:3100";
const ECHO_PORT = Number(process.env.ECHO_PORT || 7777);
const REDIS_PORT = Number(process.env.REDIS_PORT || 6379);
const SMTP_PORT = Number(process.env.SMTP_PORT || 3025);
const POP3_PORT = Number(process.env.POP3_PORT || 3110);
const MYSQL_PORT = Number(process.env.MYSQL_PORT || 3306);
const MYSQL_PASSWORD = process.env.MYSQL_PASSWORD || "testpass";
const MYSQL_DATABASE = process.env.MYSQL_DATABASE || "testdb";
const PG_PORT = Number(process.env.PG_PORT || 5432);
const PG_PASSWORD = process.env.PG_PASSWORD || "testpass";
const PG_DATABASE = process.env.PG_DATABASE || "testdb";
const MONGO_PORT = Number(process.env.MONGO_PORT || 27017);
const MONGO_USER = process.env.MONGO_USER || "mongoadmin";
const MONGO_PASSWORD = process.env.MONGO_PASSWORD || "testpass";
const SSH_PORT = Number(process.env.SSH_PORT || 2222);
const SSH_USER = process.env.SSH_USER || "root";
const SSH_PASS = process.env.SSH_PASS || "testpass";

// ---------- echo ----------
test("echo over proxy", async (t) => {
  const tc = new TelnetClient(PROXY);
  await tc.connect(ECHO_PORT, "localhost");

  await t.test("text round-trip", async () => {
    tc.send("hello proxy\n");
    const resp = await tc.receive();
    const text = new TextDecoder().decode(resp);
    assert.strictEqual(text, "hello proxy\n");
  });

  await t.test("binary round-trip", async () => {
    const bin = new Uint8Array([0x00, 0x01, 0xfe, 0xff]);
    tc.sendBytes(bin);
    const echoed = await tc.receive();
    const arr = new Uint8Array(echoed.buffer || echoed);
    assert.strictEqual(arr.length, 4);
    assert.strictEqual(arr[0], 0x00);
    assert.strictEqual(arr[1], 0x01);
    assert.strictEqual(arr[2], 0xfe);
    assert.strictEqual(arr[3], 0xff);
  });

  tc.close();
});

// ---------- redis ----------
test("redis over proxy", async (t) => {
  const rc = new RedisClient(PROXY);
  await rc.connect(REDIS_PORT, "localhost");

  await t.test("PING", async () => {
    const pong = await rc.ping();
    assert.strictEqual(pong, "PONG");
  });

  const key = "__tcp_proxy_test_" + Date.now();

  await t.test("SET + GET", async () => {
    const setReply = await rc.set(key, "test-value");
    assert.strictEqual(setReply, "OK");
    const val = await rc.get(key);
    assert.strictEqual(val, "test-value");
  });

  await t.test("GET missing key returns null", async () => {
    const nil = await rc.get(key + "_missing");
    assert.strictEqual(nil, null);
  });

  await t.test("DEL", async () => {
    const delCount = await rc.del(key);
    assert.strictEqual(delCount, 1);
  });

  await rc.quit();
});

// ---------- smtp + pop3 ----------
test("mail over proxy (SMTP send + POP3 retrieve)", async (t) => {
  const testAddr = `test-${Date.now()}@localhost`;
  const subject = "proxy-test-" + Date.now();
  const body = "Hello from tcp-proxy test!";

  await t.test("SMTP send", async () => {
    const smtp = new SmtpClient(PROXY);
    const greeting = await smtp.connect(SMTP_PORT, "localhost");
    assert.strictEqual(greeting.code, 220);

    const ehlo = await smtp.ehlo("test");
    assert.strictEqual(ehlo.code, 250);

    const from = await smtp.mailFrom("test@localhost");
    assert.strictEqual(from.code, 250);

    const to = await smtp.rcptTo(testAddr);
    assert.strictEqual(to.code, 250);

    const msg = `Subject: ${subject}\r\nFrom: test@localhost\r\nTo: ${testAddr}\r\n\r\n${body}\r\n`;
    const data = await smtp.data(msg);
    assert.strictEqual(data.code, 250);

    await smtp.quit();
  });

  await new Promise((r) => setTimeout(r, 500));

  await t.test("POP3 retrieve", async () => {
    const pop = new Pop3Client(PROXY);
    const popGreet = await pop.connect(POP3_PORT, "localhost");
    assert.ok(popGreet.ok);

    const u = await pop.user(testAddr);
    assert.ok(u.ok);
    const p = await pop.pass(testAddr);
    assert.ok(p.ok);

    const stat = await pop.stat();
    assert.ok(stat.ok);

    const retr = await pop.retr(1);
    assert.ok(retr.ok);
    assert.ok(retr.body.includes(subject), "message contains subject");
    assert.ok(retr.body.includes(body), "message contains body");

    await pop.quit();
  });
});

// ---------- mysql ----------
test("mysql over proxy", async (t) => {
  const my = new MysqlClient(PROXY);
  await my.connect(MYSQL_PORT, "localhost", "root", MYSQL_PASSWORD, MYSQL_DATABASE);

  await t.test("CREATE TABLE", async () => {
    await my.query("CREATE TABLE IF NOT EXISTS proxy_test (id INT AUTO_INCREMENT PRIMARY KEY, name VARCHAR(255))");
  });

  await t.test("INSERT rows", async () => {
    await my.query("INSERT INTO proxy_test (name) VALUES ('alice')");
    await my.query("INSERT INTO proxy_test (name) VALUES ('bob')");
  });

  await t.test("SELECT rows", async () => {
    const res = await my.query("SELECT id, name FROM proxy_test ORDER BY id");
    assert.strictEqual(res.rows.length, 2);
    assert.strictEqual(res.rows[0].name, "alice");
    assert.strictEqual(res.rows[1].name, "bob");
  });

  await t.test("DROP TABLE", async () => {
    await my.query("DROP TABLE proxy_test");
  });

  my.close();
});

// ---------- postgres ----------
test("postgres over proxy", async (t) => {
  const pg = new PostgresClient(PROXY);
  await pg.connect(PG_PORT, "localhost", "postgres", PG_PASSWORD, PG_DATABASE);

  await t.test("CREATE TABLE", async () => {
    await pg.query("CREATE TABLE IF NOT EXISTS proxy_test (id SERIAL PRIMARY KEY, name TEXT)");
  });

  await t.test("INSERT rows", async () => {
    await pg.query("INSERT INTO proxy_test (name) VALUES ('carol')");
    await pg.query("INSERT INTO proxy_test (name) VALUES ('dave')");
  });

  await t.test("SELECT rows", async () => {
    const res = await pg.query("SELECT id, name FROM proxy_test ORDER BY id");
    assert.strictEqual(res.rows.length, 2);
    assert.strictEqual(res.rows[0].name, "carol");
    assert.strictEqual(res.rows[1].name, "dave");
  });

  await t.test("DROP TABLE", async () => {
    await pg.query("DROP TABLE proxy_test");
  });

  pg.close();
});

// ---------- dns ----------
test("dns over proxy", async (t) => {
  const dns = new DnsClient(PROXY);
  await dns.connect(53, "8.8.8.8");

  await t.test("A record for example.com", async () => {
    const a = await dns.resolve("example.com", "A");
    assert.ok(a.length > 0, "at least one A record");
    assert.ok(
      a.some((r) => r.type === "A" && /^\d+\.\d+\.\d+\.\d+$/.test(r.data)),
      "A record is an IP address"
    );
  });

  await t.test("MX record for google.com", async () => {
    const mx = await dns.resolve("google.com", "MX");
    assert.ok(mx.length > 0, "at least one MX record");
    assert.ok(mx[0].data.exchange.includes("google"), "MX exchange contains google");
  });

  await t.test("TXT record for google.com", async () => {
    const txt = await dns.resolve("google.com", "TXT");
    assert.ok(txt.length > 0, "at least one TXT record");
    assert.ok(txt.some((r) => r.data.includes("v=spf1")), "TXT contains SPF record");
  });

  dns.close();
});

// ---------- mongodb ----------
test("mongodb over proxy", async (t) => {
  const mc = new MongoClient(PROXY);
  await mc.connect(MONGO_PORT, "localhost", MONGO_USER, MONGO_PASSWORD);

  await t.test("insert documents", async () => {
    const ins = await mc.insert("testdb", "proxy_test", [
      { name: "alice", age: 30 },
      { name: "bob", age: 25 },
    ]);
    assert.strictEqual(ins.ok, 1);
    assert.strictEqual(ins.n, 2);
  });

  await t.test("find documents", async () => {
    const docs = await mc.find("testdb", "proxy_test");
    assert.strictEqual(docs.length, 2);
    assert.strictEqual(docs[0].name, "alice");
    assert.strictEqual(docs[1].name, "bob");
    assert.strictEqual(docs[0].age, 30);
    assert.strictEqual(docs[1].age, 25);
  });

  await t.test("delete documents", async () => {
    const del = await mc.delete("testdb", "proxy_test");
    assert.strictEqual(del.ok, 1);
    assert.strictEqual(del.n, 2);
  });

  await t.test("verify empty after delete", async () => {
    const after = await mc.find("testdb", "proxy_test");
    assert.strictEqual(after.length, 0);
  });

  await t.test("drop collection", async () => {
    const drop = await mc.command("testdb", { drop: "proxy_test" });
    assert.strictEqual(drop.ok, 1);
  });

  mc.close();
});

// ---------- ssh ----------
test("ssh over proxy", async (t) => {
  const ssh = new SSHClient(PROXY);
  await ssh.connect(SSH_PORT, "localhost", {
    username: SSH_USER,
    password: SSH_PASS,
  });

  await t.test("exec echo", async () => {
    const result = await ssh.exec("echo hello");
    assert.strictEqual(result.stdout.trim(), "hello");
    assert.strictEqual(result.code, 0);
  });

  await t.test("exec with stderr", async () => {
    const result = await ssh.exec("echo err >&2");
    assert.strictEqual(result.stderr.trim(), "err");
    assert.strictEqual(result.code, 0);
  });

  await t.test("exec exit code", async () => {
    const result = await ssh.exec("exit 42");
    assert.strictEqual(result.code, 42);
  });

  await ssh.disconnect();
});
