import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const ui = readFileSync(new URL('./ui.ts', import.meta.url), 'utf8');
const crcPanel = readFileSync(new URL('./crc/panel.ts', import.meta.url), 'utf8');
const pmacPanel = readFileSync(new URL('./pmac/panel.ts', import.meta.url), 'utf8');
const readme = readFileSync(new URL('../README.md', import.meta.url), 'utf8');

describe('student-facing MAC boundaries', () => {
  it('does not promote avalanche output or GHASH into security claims', () => {
    expect(ui).toContain('diffusion visualization');
    expect(ui).toContain('not proof of PRF/MAC security');
    expect(ui).toContain('GCM COMPONENT — NOT A MAC BY ITSELF');
    expect(ui).not.toContain('exactly the security property a MAC needs');
    expect(ui).not.toContain('Change one byte of the message and the tag no longer matches');
    expect(ui).toContain('only a negligible chance of producing a matching tag');
    expect(ui).toContain('rather than promising that collisions are mathematically impossible');
    expect(ui).toContain('expected digest obtained through a trusted channel');
    expect(ui).toContain('an attacker can replace both');
  });

  it('requires canonical request encoding and a leakage-aware implementation', () => {
    for (const text of [ui, readme]) {
      expect(text).toContain('canonical, injective');
      expect(text).toContain('side-channel-resistant implementation');
    }
    expect(crcPanel).toContain('protects key-dependent computations from leakage');
    expect(ui).toContain('not a resumable state');
  });

  it('qualifies the physical HMAC evidence and gives a concrete encoding collision', () => {
    for (const text of [ui, readme]) {
      expect(text).toContain('21%');
      expect(text).toContain('1,250');
      expect(text).toContain('did not require control or knowledge of the input');
      expect(text).toContain('(00, 1, 1101)');
      expect(text).toContain('(001, 11, 01)');
      expect(text).toContain('empty field');
      expect(text).toContain('field order');
    }
  });

  it('pins the PMAC bound variables without transferring later-variant claims', () => {
    expect(pmacPanel).toContain('let <code>q</code> be the number of MAC queries');
    expect(pmacPanel).toContain('<code>ℓ</code> the maximum message length');
    expect(pmacPanel).toContain('<code>σ</code> the total queried blocks');
    expect(pmacPanel).toContain('message-length dependent');
    expect(pmacPanel).toContain('unresolved proof gap');
    expect(pmacPanel).toContain('not measurements made by this browser');
  });

  it('states the GHASH representation and bare-CRC construction boundaries', () => {
    for (const text of [ui, readme]) {
      expect(text).toContain('80…00');
      expect(text).toContain('00…01');
      expect(text).toContain('not interchangeable');
    }
    expect(crcPanel).toContain('bare, public CRC-32');
    expect(crcPanel).toContain('authentication claim belongs to the complete construction');
    expect(crcPanel).toContain('not a production recommendation');
  });

  it('keeps Poly1305 key generation and GHASH table scope accurate', () => {
    expect(ui).not.toContain('RECOMMENDED (always with ChaCha20)');
    expect(ui).toContain('ONE-TIME KEY REQUIRED');
    expect(ui).toContain('Poly1305 is not intrinsically restricted to ChaCha20 key generation');
    expect(ui).toContain('GHASH gets no standalone classification');
    expect(ui).toContain('N/A — not a standalone MAC');
  });
});
