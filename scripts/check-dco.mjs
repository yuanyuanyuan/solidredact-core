#!/usr/bin/env node
/**
 * Developer Certificate of Origin (DCO v1.1) Signed-off-by checker.
 * Zero dependencies.
 */
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const SIGNED_OFF_RE = /^Signed-off-by:\s+.+\s+<[^<>@\s]+@[^<>@\s]+>\s*$/im;

function parseArgs(argv) {
  const opts = {
    repo: process.cwd(),
    base: '',
    head: 'HEAD',
    all: argv.includes('--all'),
  };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--repo' && argv[i + 1]) opts.repo = path.resolve(argv[++i]);
    else if (argv[i] === '--base' && argv[i + 1]) opts.base = argv[++i];
    else if (argv[i] === '--head' && argv[i + 1]) opts.head = argv[++i];
  }
  return opts;
}

function git(repo, args) {
  return execFileSync('git', ['-C', repo, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim();
}

function tryGit(repo, args) {
  try {
    return git(repo, args);
  } catch {
    return null;
  }
}

export function checkDco({ repo = process.cwd(), base = '', head = 'HEAD', all = false } = {}) {
  let revSpec;
  if (all) {
    revSpec = head;
  } else if (base && !/^0+$/.test(base) && tryGit(repo, ['rev-parse', '--verify', `${base}^{commit}`])) {
    revSpec = `${base}..${head}`;
  } else {
    revSpec = head;
  }

  const out = git(repo, ['rev-list', '--no-merges', revSpec]);
  const commits = out ? out.split(/\r?\n/).filter(Boolean) : [];
  const missing = [];

  for (const sha of commits) {
    const body = git(repo, ['show', '-s', '--format=%B', sha]);
    if (!SIGNED_OFF_RE.test(body)) {
      const subject = git(repo, ['show', '-s', '--format=%s', sha]);
      missing.push({ sha, subject });
    }
  }

  return {
    ok: missing.length === 0,
    revSpec,
    checked: commits.length,
    missing,
  };
}

function isMain() {
  if (!process.argv[1]) return false;
  return import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
}

if (isMain()) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const res = checkDco(opts);
    if (!res.ok) {
      console.error(`FAIL  check-dco (${res.revSpec}): ${res.missing.length}/${res.checked} commits missing Signed-off-by:`);
      for (const m of res.missing) {
        console.error(`  - ${m.sha.slice(0, 12)} ${m.subject}`);
      }
      process.exit(1);
    }
    console.log(`PASS  check-dco (${res.revSpec}): ${res.checked}/${res.checked} commits signed off`);
  } catch (err) {
    console.error(`FAIL  check-dco — ${err?.message || err}`);
    process.exit(1);
  }
}
