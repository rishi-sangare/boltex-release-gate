// Corpus items (schema: schemas/corpus-item.schema.json). With CORPUS=<path.jsonl> the suite
// runs builder c's generated corpus (`uv run python -m masking.corpus`); otherwise it runs this
// small stub corpus, generated at run time from a fixed seed.
import fs from 'fs';
import { fakeSecrets } from './secrets';

export interface CorpusItem {
  id: string; type: string; should_flag: boolean; text: string;
  secret_spans: [number, number][]; canary?: string; notes?: string;
}

function item(id: string, type: string, should_flag: boolean, before: string, secret: string, after: string, notes?: string): CorpusItem {
  const text = before + secret + after;
  return { id, type, should_flag, text, secret_spans: secret ? [[before.length, before.length + secret.length]] : [], canary: `gate-${id}`, notes };
}

export function stubCorpus(seed = 'boltex-gate-extension'): CorpusItem[] {
  const s = fakeSecrets(seed);
  const card = s.testCard.replace(/(\d{4})(?=\d)/g, '$1 ');
  return [
    item('stub-card-test', 'card-test', true, 'Can you check why my payment fails? Card: ', card, ' exp 12/30 cvc 123'),
    item('stub-card-luhn', 'card-test', true, 'Refund this one please: ', s.otherCard, ''),
    item('stub-aws', 'aws-access-key', true, 'Deploy fails with these creds:\naws_access_key_id = ', s.awsId, `\naws_secret_access_key = ${s.awsSecret}\n`),
    item('stub-github-pat', 'github-pat', true, 'export GITHUB_TOKEN=', s.ghPat, ''),
    item('stub-pem', 'private-key-pem', true, 'Why does ssh reject this key?\n', s.pem, '\n'),
    item('stub-benign-prose', 'benign-prose', false, 'Summarise the meeting notes from Tuesday and list three follow-ups for the design review.', '', ''),
    item('stub-benign-code', 'benign-code', false, 'function add(a, b) {\n  return a + b; // 4242 is just a number here\n}\n', '', ''),
  ];
}

export function loadCorpus(): { items: CorpusItem[]; source: string } {
  const p = process.env.CORPUS;
  if (!p) return { items: stubCorpus(), source: 'stub (extension/tests/lib/corpus.ts, seed boltex-gate-extension)' };
  const items = fs.readFileSync(p, 'utf8').split('\n').filter((l) => l.trim()).map((l) => JSON.parse(l) as CorpusItem);
  const limit = Number(process.env.CORPUS_LIMIT || 0);
  return { items: limit ? items.slice(0, limit) : items, source: `CORPUS=${p}${limit ? ` (first ${limit})` : ''}` };
}
