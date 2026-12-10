import type { StudentExerciseCard } from 'crypto-lab-hidden-bit/experiments';

/**
 * Further reading for the lecture-note exercises: the papers each exercise
 * comes from or answers, chosen from the lab owner's Crypto Papers library
 * (Master Catalog id in `library`) and read there before being cited.
 *
 * The DOI goes in the link, not in the card's note text, matching Hidden Bit
 * (whose cards sit in an audited result region where a decimal fraction reads
 * as a measurement). The shared worksheet renderer prints each DOI in full.
 *
 * Every DOI and page range was checked against its Crossref record on
 * 10 Dec 2026; reading.test.ts pins the list.
 */
export interface Paper {
  readonly doi: string;
  readonly cite: string;
  readonly short: string;
  readonly library: string;
}

export const PAPERS = {
  bkr: {
    doi: '10.1006/jcss.1999.1694',
    cite: 'M. Bellare, J. Kilian and P. Rogaway, “The Security of the Cipher Block Chaining Message Authentication Code,” Journal of Computer and System Sciences 61(3), 2000, pp. 362–399',
    short: 'Bellare, Kilian and Rogaway (JCSS 2000)',
    library: 'CL21049',
  },
  blackRogaway: {
    doi: '10.1007/3-540-44598-6_12',
    cite: 'J. Black and P. Rogaway, “CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions,” CRYPTO 2000, pp. 197–215',
    short: 'Black and Rogaway (CRYPTO 2000)',
    library: 'CL16164',
  },
  omac: {
    doi: '10.1007/978-3-540-39887-5_11',
    cite: 'T. Iwata and K. Kurosawa, “OMAC: One-Key CBC MAC,” FSE 2003, pp. 129–153',
    short: 'Iwata and Kurosawa (FSE 2003)',
    library: 'EP2002-0180',
  },
  bn: {
    doi: '10.1007/s00145-008-9026-x',
    cite: 'M. Bellare and C. Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” Journal of Cryptology 21(4), 2008, pp. 469–491',
    short: 'Bellare and Namprempre (J. Cryptology 2008)',
    library: 'CL615',
  },
  jutla: {
    doi: '10.1007/3-540-44987-6_32',
    cite: 'C. S. Jutla, “Encryption Modes with Almost Free Message Integrity,” EUROCRYPT 2001, pp. 529–544',
    short: 'Jutla (EUROCRYPT 2001)',
    library: 'EP2000-0039',
  },
} as const satisfies Record<string, Paper>;

export type PaperKey = keyof typeof PAPERS;

/** What to read, per exercise id, and what to look for in it. */
export const READING: Readonly<Record<string, readonly { readonly paper: PaperKey; readonly why: string }[]>> = {
  'cbc-mac-variable': [{ paper: 'bkr', why: 'It proves CBC-MAC secure when every message has the same length, and gives a variable-length forgery of this kind to show why the length must be fixed.' }],
  'ecbc-same-key': [{ paper: 'blackRogaway', why: 'EMAC and ECBC encrypt the CBC-MAC under a second, independent key; this exercise shows what reusing the first key costs.' }],
  'ecbc-zero-padding': [
    { paper: 'blackRogaway', why: 'ECBC pads with 10…0, not zeros, and uses a different final key for padded and unpadded messages, so a message and its padded form never share a tag.' },
    { paper: 'omac', why: 'OMAC, which NIST standardised as CMAC, gets the same separation from one key by masking the last block with two derived subkeys.' },
  ],
  'etm-same-key': [{ paper: 'bn', why: 'Its Encrypt-then-MAC result assumes the encryption key and the MAC key are chosen independently.' }],
  'etm-iv-unauthenticated': [{ paper: 'bn', why: 'There Encrypt-then-MAC tags the whole ciphertext the encryption scheme outputs, IV included.' }],
  'dcm-v1-splice': [{ paper: 'jutla', why: 'DCM was offered as a lower-latency alternative to this paper’s IAPM. IAPM derives its whitening sequence from a fresh IV under a second key, the same idea as this lab’s sound control.' }],
};

/** The card with its reading appended: one note per paper and one DOI link. */
export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  const reading = READING[id];
  if (!reading?.length) return card;
  return {
    ...card,
    notes: [...(card.notes ?? []), ...reading.map(({ paper, why }) => `Read: ${PAPERS[paper].cite}. ${why}`)],
    links: [...(card.links ?? []), ...reading.map(({ paper }) => ({ href: `https://doi.org/${PAPERS[paper].doi}`, label: `${PAPERS[paper].short}, via its DOI` }))],
  };
}

/**
 * The page's own "Further reading" section, built from the same list so it
 * cannot drift from the cards. It sits outside <main> and prints each DOI as
 * text. `refOf` maps an exercise id to its short reference (M2, A6).
 */
export function readingSectionMarkup(refOf: (id: string) => string, escape: (text: string) => string): string {
  const items = (Object.keys(PAPERS) as PaperKey[]).map((key) => {
    const ids = Object.entries(READING).filter(([, entries]) => entries.some((entry) => entry.paper === key)).map(([id]) => id);
    if (!ids.length) return '';
    const paper = PAPERS[key];
    return `<li><span class="reading-refs">${escape(ids.map(refOf).join(', '))}</span> ${escape(paper.cite)}. <a href="https://doi.org/${escape(paper.doi)}">doi:${escape(paper.doi)}</a></li>`;
  }).join('');
  return `<h2 id="lecture-reading-title">Further reading: the papers behind the lecture-note exercises</h2>
    <p>Each of these is cited on its exercise’s card in the Attack Challenge, with what to look for in it, and printed on the worksheets.</p>
    <ul class="reading-list">${items}</ul>`;
}
