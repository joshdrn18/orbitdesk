export const BIO_BLOCK_LIMIT = 24;

type ImportedLink = {
  client_key: string;
  title: string;
  url: string;
  icon: string;
  is_active: number;
};

export function importBioDraft<T>(existing: T[], input: string):
  { error: string } | { links: (T | ImportedLink)[]; count: number } {
  const lines = input.split(/\r?\n/).map((line, i) => ({ text: line.trim(), number: i + 1 })).filter(row => row.text);
  if (!lines.length) return { error: 'Paste at least one link.' };
  const slots = Math.max(0, BIO_BLOCK_LIMIT - existing.length);
  if (lines.length > slots) return { error: 'Only ' + slots + ' link slots available.' };
  const added: ImportedLink[] = [];
  for (const { text: line, number } of lines) {
    const sep = line.indexOf('|');
    const raw = sep < 0 ? line : line.slice(sep + 1).trim();
    try {
      const url = new URL(raw);
      if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password || raw.length > 2048) throw Error();
      const title = sep < 0 ? url.hostname.replace(/^www\./, '') : line.slice(0, sep).trim();
      if (!title || title.length > 60) throw Error();
      added.push({ client_key: crypto.randomUUID(), title, url: raw, icon: 'link', is_active: 1 });
    } catch {
      return { error: 'Line ' + number + ': use a valid HTTP(S) URL and a title up to 60 characters.' };
    }
  }
  return { links: [...existing, ...added], count: added.length };
}
