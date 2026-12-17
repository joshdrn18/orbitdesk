import test from 'node:test';
import assert from 'node:assert/strict';
import { importBioDraft } from '../src/bio-bulk-import.ts';

for (const [existing, incoming, allowed] of [[20,1,true], [20,4,true], [23,1,true], [24,1,false]]) {
  test(`bulk import: ${existing} existing + ${incoming} incoming`, () => {
    const original = Array.from({ length: existing }, (_, i) => ({ title: 'Existing ' + i }));
    const input = Array.from({ length: incoming }, (_, i) => `New ${i}|https://example.com/${i}`).join('\n');
    const result = importBioDraft(original, input);
    assert.equal(original.length, existing);
    if (!allowed) {
      assert.deepEqual(result, { error: 'Only 0 link slots available.' });
      return;
    }
    assert.equal(result.count, incoming);
    assert.equal(result.links.length, existing + incoming);
    assert.deepEqual(result.links.slice(0, existing), original);
    assert.equal(result.links.at(-1).url, `https://example.com/${incoming - 1}`);
  });
}

test('bulk import rejects an invalid second row without changing the draft', () => {
  const original = [{ title: 'Existing' }];
  assert.match(importBioDraft(original, 'https://example.com\nBroken|ftp://example.com').error, /^Line 2:/);
  assert.equal(original.length, 1);
});

test('sections use space, and over-capacity import preserves every existing block', () => {
  const original = Array.from({length: 23}, () => ({icon:'section'}));
  assert.deepEqual(importBioDraft(original, 'https://example.com\nhttps://example.org'), {error:'Only 1 link slots available.'});
  assert.equal(original.length, 23);
});

test('empty lines do not consume slots, but errors show the pasted line number', () => {
  const original = [];
  assert.match(importBioDraft(original, '\r\nhttps://example.com\r\n\r\nBroken|not-a-url').error, /^Line 4:/);
  assert.deepEqual(original, []);
});

test('bare URL supplies a title and link with unique draft key', () => {
  const result = importBioDraft([], 'https://www.example.com/a\nhttps://example.com/b');
  assert.equal(result.links[0].title, 'example.com');
  assert.equal(result.links[0].is_active, 1);
  assert.notEqual(result.links[0].client_key, result.links[1].client_key);
});
