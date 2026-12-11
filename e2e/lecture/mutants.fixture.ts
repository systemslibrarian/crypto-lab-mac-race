import { mountStudentWorkspace } from 'crypto-lab-hidden-bit/experiments';
import 'crypto-lab-hidden-bit/experiments/style.css';
import { lectureExercises } from '../../src/challenge/lecture/exercises';

/**
 * TEST-ONLY. Mounts the real shared workspace (editor, runner, isolated
 * iframe/worker runtime, accounting) with every lecture exercise's SOUND
 * construction behind the same oracle interface: CMAC for M1–M5, HMAC for M6,
 * Encrypt-then-MAC with an independent HMAC key over IV ‖ C for A1–A5.
 * Never imported by the app.
 */
export function mountControls(variant: 'weak' | 'sound'): void {
  const panel = document.createElement('section');
  panel.id = 'challenge';
  document.body.append(panel);
  mountStudentWorkspace(panel, {
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Write a forger and measure whether the selected control accepts it.',
    exercises: lectureExercises(variant),
    languages: ['python', 'javascript'],
    rules: variant === 'sound' ? 'Mutation control: sound constructions behind the lecture exercises’ oracle interfaces.' : 'Compatibility fixture: production lecture games with the retained JavaScript runtime.',
    primer: false,
    // This fixture is built without the site's base; Pyodide is still served under it.
    pyodideUrl: new URL('pyodide/', window.location.href).href,
  });
}
