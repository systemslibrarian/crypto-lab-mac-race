import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const ui = readFileSync(new URL('./ui.ts', import.meta.url), 'utf8');
const crcPanel = readFileSync(new URL('./crc/panel.ts', import.meta.url), 'utf8');
const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');

describe('student-facing MAC boundaries', () => {
  it('does not promote avalanche output or GHASH into security claims', () => {
    expect(ui).toContain('diffusion visualization');
    expect(ui).toContain('not proof of PRF/MAC security');
    expect(ui).toContain('GCM COMPONENT — NOT A MAC BY ITSELF');
    expect(ui).not.toContain('exactly the security property a MAC needs');
  });

  it('requires canonical request encoding and a leakage-aware implementation', () => {
    for (const text of [ui, readme]) {
      expect(text).toContain('canonical, injective');
      expect(text).toContain('side-channel-resistant implementation');
    }
    expect(crcPanel).toContain('protects key-dependent computations from leakage');
    expect(ui).toContain('not a resumable state');
  });
});
