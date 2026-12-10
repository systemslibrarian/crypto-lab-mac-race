import { describe, expect, it } from 'vitest';
import { LECTURE_DEFINITIONS, lectureExercises } from './exercises';
import { PAPERS, READING } from './reading';

describe('lecture reading list', () => {
  const ids = new Set(LECTURE_DEFINITIONS.map((definition) => definition.id));

  it('names only exercises that exist', () => {
    for (const id of Object.keys(READING)) expect(ids.has(id), id).toBe(true);
  });

  it('pins every DOI that was checked against Crossref on 10 Dec 2026', () => {
    expect(Object.fromEntries(Object.entries(PAPERS).map(([key, paper]) => [key, paper.doi]))).toEqual({
      bkr: '10.1006/jcss.1999.1694',
      blackRogaway: '10.1007/3-540-44598-6_12',
      omac: '10.1007/978-3-540-39887-5_11',
      bn: '10.1007/s00145-008-9026-x',
      jutla: '10.1007/3-540-44987-6_32',
    });
    for (const paper of Object.values(PAPERS)) expect(paper.library).toMatch(/^(CL\d+|EP\d{4}-\d{4})$/);
  });

  it('adds one note and one DOI link per paper, and keeps the DOI out of the note text', () => {
    const exercises = lectureExercises();
    for (const [id, entries] of Object.entries(READING)) {
      const card = exercises.find((exercise) => exercise.id === id)!.card!;
      for (const { paper } of entries) {
        expect(card.links).toContainEqual(expect.objectContaining({ href: `https://doi.org/${PAPERS[paper].doi}` }));
        const note = card.notes!.find((line) => line.startsWith(`Read: ${PAPERS[paper].cite}.`));
        expect(note, `${id} ${paper}`).toBeDefined();
        expect(note!).not.toMatch(/\d+\.\d+/);
      }
    }
  });
});
