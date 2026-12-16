// @vitest-environment node
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import indexHtml from '../index.html?raw';
import { brandFiles } from '../src/components/brand/svg';

// The committed files, read as text (Vite raw imports).
const files = import.meta.glob<string>(['../public/brand/*.svg', '../public/favicon.svg'], {
  query: '?raw',
  import: 'default',
  eager: true,
});

describe('brand files', () => {
  it('match the geometry the app draws (regenerate with scripts/brand-assets.ts)', () => {
    const expected = brandFiles();
    expect(
      Object.keys(files)
        .map((path) => path.split('/').pop())
        .sort(),
    ).toEqual(Object.keys(expected).sort());
    for (const [path, text] of Object.entries(files)) {
      const name = path.split('/').pop() ?? '';
      expect(text, name).toBe(expected[name]);
    }
  });

  it('contain no script, link or external reference', () => {
    for (const [path, text] of Object.entries(files)) {
      expect(text, path).not.toMatch(/<script|href=|url\(|https?:\/\/(?!www\.w3\.org)/i);
    }
  });
});

/** Width and height of a PNG, from its IHDR chunk. */
function pngSize(png: Buffer): [number, number] {
  expect(png.subarray(0, 8)).toEqual(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  expect(png.subarray(12, 16).toString('ascii')).toBe('IHDR');
  return [png.readUInt32BE(16), png.readUInt32BE(20)];
}

describe('icons in the page head (S49)', () => {
  const read = (path: string) => readFileSync(new URL(`../public${path}`, import.meta.url));

  it('link only files that exist', () => {
    const hrefs = [
      ...indexHtml.matchAll(/<link rel="(?:icon|apple-touch-icon)"[^>]*href="([^"]+)"/g),
    ];
    expect(hrefs.map((match) => match[1])).toEqual([
      '/favicon.ico',
      '/favicon.svg',
      '/apple-touch-icon.png',
    ]);
    for (const [, href] of hrefs) expect(read(href ?? '').length).toBeGreaterThan(0);
  });

  it('give favicon.ico the 16, 32 and 48 px images, each a PNG of its size', () => {
    const ico = read('/favicon.ico');
    expect([ico.readUInt16LE(0), ico.readUInt16LE(2), ico.readUInt16LE(4)]).toEqual([0, 1, 3]);
    const sizes = [0, 1, 2].map((index) => {
      const entry = 6 + 16 * index;
      const declared = ico.readUInt8(entry);
      const length = ico.readUInt32LE(entry + 8);
      const offset = ico.readUInt32LE(entry + 12);
      expect(pngSize(ico.subarray(offset, offset + length))).toEqual([declared, declared]);
      return declared;
    });
    expect(sizes).toEqual([16, 32, 48]);
  });

  it('give iOS an opaque 180 px icon', () => {
    const png = read('/apple-touch-icon.png');
    expect(pngSize(png)).toEqual([180, 180]);
    // Colour type 2 is RGB without alpha: iOS rounds the corners itself.
    expect(png.readUInt8(25)).toBe(2);
  });
});
