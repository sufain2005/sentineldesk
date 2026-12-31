import fs from "fs";
import path from "path";
import { spawn, spawnSync } from "child_process";

function loadDotEnv() {
  const envPath = path.join(process.cwd(), ".env");
  if (!fs.existsSync(envPath)) return;
  for (const rawLine of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    process.env[key] = val;
  }
}

function maskSecrets(text) {
  let out = String(text || "");
  out = out
    .replace(/postgresql:\/\/[^@\s"']+@[^\s"']+/gi, "postgresql://***:***@ep-***.<masked>.neon.tech/<db>")
    .replace(/postgres:\/\/[^@\s"']+@[^\s"']+/gi, "postgres://***:***@ep-***.<masked>.neon.tech/<db>")
    .replace(/ep-[a-z0-9-]+(\.c-\d+)?\.[a-z0-9-]+\.aws\.neon\.tech/gi, "ep-***.<masked>.neon.tech")
    .replace(/ep-[a-z0-9-]+/gi, "ep-***");

  for (const secretKey of [
    "DATABASE_URL",
    "DIRECT_URL",
    "AUTH_SECRET",
    "NEXTAUTH_SECRET",
    "CRON_SECRET",
    "FIRST_ADMIN_BOOTSTRAP_TOKEN",
  ]) {
    const val = process.env[secretKey];
    if (val && val.length >= 6) {
      out = out.split(val).join(`[REDACTED_${secretKey}]`);
    }
  }
  return out;
}

async function runSuite(cmd, args, logPath, idleTimeoutMs = 45000) {
  const fullCmd = `${cmd} ${args.join(" ")}`;
  const header = `\n================================================================================\nCOMMAND: ${fullCmd}\nSTARTED: ${new Date().toISOString()}\n================================================================================\n`;
  process.stdout.write(header);
  fs.appendFileSync(logPath, header, "utf8");

  return new Promise((resolve) => {
    const start = Date.now();
    let outputBuf = "";
    let timedOut = false;

    const child = spawn(cmd, args, {
      shell: true,
      env: { ...process.env, SENTINEL_STORAGE_BACKEND: "postgres" },
      stdio: ["ignore", "pipe", "pipe"],
    });

    let timer = null;
    const resetTimer = () => {
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timedOut = true;
        const msg = `\n[TIMEOUT after ${idleTimeoutMs}ms idle — likely open Prisma TCP pool handle without prisma.$disconnect()]\n`;
        process.stdout.write(msg);
        fs.appendFileSync(logPath, msg, "utf8");
        if (process.platform === "win32" && child.pid) {
          spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"]);
        } else {
          child.kill("SIGKILL");
        }
      }, idleTimeoutMs);
    };
    resetTimer();

    const onChunk = (chunk) => {
      resetTimer();
      const masked = maskSecrets(chunk.toString("utf8"));
      outputBuf += masked;
      process.stdout.write(masked);
      fs.appendFileSync(logPath, masked, "utf8");
    };

    child.stdout.on("data", onChunk);
    child.stderr.on("data", onChunk);

    child.on("close", (code) => {
      if (timer) clearTimeout(timer);
      const elapsedMs = Date.now() - start;
      const footer = `\n[EXIT CODE: ${code} | TIMED_OUT: ${timedOut} | DURATION: ${elapsedMs}ms]\n`;
      process.stdout.write(footer);
      fs.appendFileSync(logPath, footer, "utf8");
      resolve({ command: fullCmd, exitCode: code, timedOut, elapsedMs, outputBuf });
    });
  });
}

async function main() {
  loadDotEnv();
  const outPath = path.join(process.cwd(), "audit", "test-run-neon.txt");
  fs.writeFileSync(
    outPath,
    `SENTINEL DESK NEON TEST RUN (${new Date().toISOString()})\n`,
    "utf8"
  );

  const commands = [
    ["npm", ["run", "test:postgres"]],
    ["npm", ["run", "test:week1"]],
    ["npm", ["run", "test:phase-a"]],
    ["npm", ["run", "test:week2"]],
    ["npx", ["tsx", "scripts/test-stage8-security-verification.ts"]],
  ];

  const results = [];
  for (const [cmd, args] of commands) {
    const r = await runSuite(cmd, args, outPath, 180000);
    results.push({
      command: r.command,
      exitCode: r.exitCode,
      timedOut: r.timedOut,
      elapsedMs: r.elapsedMs,
    });
  }

  console.log("\n=== SUMMARY TABLE ===");
  console.table(results);
}

main();
