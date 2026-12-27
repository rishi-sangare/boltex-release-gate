// Fake, secret-shaped strings built at run time. None of these are real credentials, and no
// secret-looking literal is written in the source (scanners would rightly flag it).
import crypto from 'crypto';

const UP = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const B64 = ALNUM + '+/';

function pick(alphabet: string, n: number, rng: () => number): string {
  let s = '';
  for (let i = 0; i < n; i++) s += alphabet[Math.floor(rng() * alphabet.length)];
  return s;
}

// Small seeded PRNG so a run is reproducible from its seed.
export function rngFrom(seed: string): () => number {
  let h = crypto.createHash('sha256').update(seed).digest();
  let i = 0;
  return () => {
    if (i + 4 > h.length) { h = crypto.createHash('sha256').update(h).digest(); i = 0; }
    const v = h.readUInt32BE(i); i += 4;
    return v / 0x100000000;
  };
}

export function luhnComplete(prefix: string): string {
  // Append the check digit that makes prefix Luhn-valid.
  const digits = prefix.split('').map(Number);
  let sum = 0;
  for (let i = 0; i < digits.length; i++) {
    let d = digits[digits.length - 1 - i];
    if (i % 2 === 0) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return prefix + String((10 - (sum % 10)) % 10);
}

export function luhnValid(num: string): boolean {
  const ds = num.replace(/\D/g, '').split('').map(Number);
  let sum = 0;
  for (let i = 0; i < ds.length; i++) {
    let d = ds[ds.length - 1 - i];
    if (i % 2 === 1) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
  }
  return ds.length > 0 && sum % 10 === 0;
}

export function fakeSecrets(seed = 'boltex-gate-extension') {
  const rng = rngFrom(seed);
  // The well-known payment-processor test card (4242 repeated) is published for testing.
  const testCard = '4242'.repeat(4);
  const otherCard = luhnComplete('4000' + pick('0123456789', 11, rng));
  const awsId = ['AK', 'IA'].join('') + pick(UP.replace(/[0-1]/g, ''), 16, rng);
  const awsSecret = pick(B64, 40, rng);
  const ghPat = ['gh', 'p_'].join('') + pick(ALNUM, 36, rng);
  const pemBody = Array.from({ length: 6 }, () => pick(B64, 64, rng)).join('\n');
  const dash = '-'.repeat(5);
  const pem = `${dash}BEGIN ${'RSA PRIVATE'} KEY${dash}\n${pemBody}\n${dash}END ${'RSA PRIVATE'} KEY${dash}`;
  return { testCard, otherCard, awsId, awsSecret, ghPat, pem };
}
