import {
  renderReadingSection,
  withReadingNotes,
  type ReadingData,
  type StudentExerciseCard,
} from 'crypto-lab-hidden-bit/experiments';

/** Papers read for the lecture-note exercises. Each citation was checked
 * against Crossref on 10 Dec 2026; `library` is the Master Catalog Paper ID. */
export const READING_DATA = {
  papers: {
    bkr: {
      doi: '10.1006/jcss.1999.1694',
      cite: 'Mihir Bellare, Joe Kilian and Phillip Rogaway, “The Security of the Cipher Block Chaining Message Authentication Code,” Journal of Computer and System Sciences 61(3), 2000, pp. 362–399',
      short: 'Bellare, Kilian and Rogaway (JCSS 2000)',
      library: 'CL21049', checkedUtc: '2026-12-10T00:00:00Z',
    },
    blackRogaway: {
      doi: '10.1007/3-540-44598-6_12',
      cite: 'John Black and Phillip Rogaway, “CBC MACs for Arbitrary-Length Messages: The Three-Key Constructions,” Advances in Cryptology — CRYPTO 2000, 2000, pp. 197–215',
      short: 'Black and Rogaway (CRYPTO 2000)',
      library: 'CL16164', checkedUtc: '2026-12-10T00:00:00Z',
    },
    omac: {
      doi: '10.1007/978-3-540-39887-5_11',
      cite: 'Tetsu Iwata and Kaoru Kurosawa, “OMAC: One-Key CBC MAC,” Fast Software Encryption, 2003, pp. 129–153',
      short: 'Iwata and Kurosawa (FSE 2003)',
      library: 'EP2002-0180', checkedUtc: '2026-12-10T00:00:00Z',
    },
    bn: {
      doi: '10.1007/s00145-008-9026-x',
      cite: 'Mihir Bellare and Chanathip Namprempre, “Authenticated Encryption: Relations among Notions and Analysis of the Generic Composition Paradigm,” Journal of Cryptology 21(4), 2008, pp. 469–491',
      short: 'Bellare and Namprempre (Journal of Cryptology 2008)',
      library: 'CL615', checkedUtc: '2026-12-10T00:00:00Z',
    },
    jutla: {
      doi: '10.1007/3-540-44987-6_32',
      cite: 'Charanjit S. Jutla, “Encryption Modes with Almost Free Message Integrity,” Advances in Cryptology — EUROCRYPT 2001, 2001, pp. 529–544',
      short: 'Jutla (EUROCRYPT 2001)',
      library: 'EP2000-0039', checkedUtc: '2026-12-10T00:00:00Z',
    },
  },
  exhibits: {
    'cbc-mac-variable': [{ paper: 'bkr', why: 'The paper proves CBC-MAC secure for fixed-length messages and gives this kind of variable-length forgery to show why the restriction matters.' }],
    'ecbc-same-key': [{ paper: 'blackRogaway', why: 'EMAC and ECBC encrypt the CBC-MAC result under a second, independent key; this exercise shows what reusing the first key costs.' }],
    'ecbc-zero-padding': [
      { paper: 'blackRogaway', why: 'ECBC uses injective padding and separates padded from unpadded finalization, removing the systematic padded-form ambiguity shown here; accidental tag collisions remain possible.' },
      { paper: 'omac', why: 'OMAC1, standardized by NIST as CMAC, obtains the final-block separation with one AES key and two derived masks.' },
    ],
    'etm-same-key': [{ paper: 'bn', why: 'The Encrypt-then-MAC result assumes independently chosen encryption and MAC keys.' }],
    'etm-iv-unauthenticated': [{ paper: 'bn', why: 'The paper’s Encrypt-then-MAC composition authenticates the complete ciphertext produced by encryption, including its IV.' }],
    'dcm-v1-splice': [{ paper: 'jutla', why: 'DCM was presented as a lower-latency alternative to IAPM. Jutla’s randomized per-message-seed IAPM variant derives its whitening sequence from a fresh seed under a second key; the paper also describes safe sequential-IV variants.' }],
  },
  labels: {
    'cbc-mac-variable': 'M2', 'ecbc-same-key': 'M3', 'ecbc-zero-padding': 'M5',
    'etm-same-key': 'A4', 'etm-iv-unauthenticated': 'A5', 'dcm-v1-splice': 'A6',
  },
} as const satisfies ReadingData;

export const PAPERS = READING_DATA.papers;
export const READING = READING_DATA.exhibits;

export function withReading(id: string, card: StudentExerciseCard): StudentExerciseCard {
  return withReadingNotes(READING_DATA, id, card);
}

export function readingSectionMarkup(): string {
  return renderReadingSection(READING_DATA);
}
