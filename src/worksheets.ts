import { renderWorksheet } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/worksheet.css';
import { BELLARE_CREDIT } from 'crypto-lab-hidden-bit/credit';
import { LECTURE_CREDIT } from './challenge/lecture/credit';
import { LECTURE_DEFINITIONS, lectureExercises } from './challenge/lecture/exercises';
import { READING_DATA } from './challenge/lecture/reading';

const instructor = document.documentElement.dataset.worksheet === 'instructor';
const refs = new Map(LECTURE_DEFINITIONS.map((definition) => [definition.id, definition.ref]));

renderWorksheet(document.querySelector<HTMLElement>('#worksheet')!, {
  reading: READING_DATA,
  lab: 'MAC RACE',
  labHref: '../#challenge',
  title: 'Forge a MAC, forge a ciphertext (M1–M6, A1–A8)',
  instructor,
  exercises: lectureExercises('weak'),
  refOf: (exercise) => refs.get(exercise.id) ?? exercise.id,
  credits: [
    { text: LECTURE_CREDIT },
    BELLARE_CREDIT,
    { text: 'A6–A8: Dual Counter Mode was designed by M. Boyle and C. Salter (NSA, 2001); the attacks are from P. Donescu, V. D. Gligor and D. Wagner (2001).', href: 'https://people.eecs.berkeley.edu/~daw/papers/dcm-prelim.pdf' },
  ],
  kitHref: '../mac-race-python-kit.zip',
  otherVersionHref: instructor ? './' : './instructor.html',
});
