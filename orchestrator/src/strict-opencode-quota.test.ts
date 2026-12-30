import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync, symlinkSync, linkSync, renameSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createOpenCodeQuotaProbe } from './strict-opencode-quota.js';

const marker = 'ERROR 2026-12-30T00:53:46.724Z error=free usage limit reached\n';
function fixture() {
  const home = mkdtempSync(join(tmpdir(), 'strict-quota-'));
  const log = join(home, 'data', 'opencode', 'log');
  mkdirSync(log, { recursive: true });
  return { home, log, probe: createOpenCodeQuotaProbe(home, 'opencode'), close: () => rmSync(home, { recursive: true, force: true }) };
}
test('quota diagnostic requires the observed explicit error marker, not silence, generic 429, or arbitrary text', {skip:process.platform!=='linux'}, () => {
  const f = fixture();
  try {
    assert.equal(f.probe(), null);
    const log = join(f.log, 'provider.log');
    writeFileSync(log, 'INFO 2026-12-30T00:53:46.724Z free usage limit reached\nERROR 2026-12-30T00:53:46.724Z HTTP 429\nERROR free usage limit reached\n');
    assert.equal(f.probe(), null);
    writeFileSync(log, marker);
    assert.match(f.probe()!, /free usage limit reached/);
  } finally { f.close(); }
});
test('attacker-controlled symlink/hardlink leaves negative-only diagnostic unavailable', {skip:process.platform!=='linux'}, () => {
  const f = fixture();
  try {
    const outside = join(f.home, 'outside.log');
    writeFileSync(outside, marker);
    symlinkSync(outside, join(f.log, 'link.log'));
    linkSync(outside, join(f.log, 'hard.log'));
    assert.equal(f.probe(), null);
    rmSync(f.log, { recursive: true });
    const outsideDir=join(f.home,'outside-dir');mkdirSync(outsideDir);writeFileSync(join(outsideDir,'provider.log'),marker);
    symlinkSync(outsideDir, f.log);
    assert.equal(f.probe(), null);
  } finally { f.close(); }
});
test('a replaced data root cannot contribute log evidence even at the same path', {skip:process.platform!=='linux'}, () => {
  const f = fixture();
  try {
    renameSync(join(f.home,'data'),join(f.home,'old'));
    mkdirSync(f.log,{recursive:true});writeFileSync(join(f.log,'provider.log'),marker);
    assert.equal(f.probe(), null);
  } finally { f.close(); }
});
test('tails are bounded, a current quota refusal is reported without retaining body', {skip:process.platform!=='linux'}, () => {
  const f = fixture();
  try {
    const log=join(f.log,'provider.log');
    writeFileSync(log, marker + 'x'.repeat(80*1024));
    assert.equal(f.probe(), null);
    writeFileSync(log, 'x'.repeat(80*1024)+'\n'+marker);
    assert.equal(f.probe(), 'free usage limit reached (OpenCode provider log; no retry)');
  } finally { f.close(); }
});
