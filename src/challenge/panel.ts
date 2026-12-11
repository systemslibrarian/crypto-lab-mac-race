import { mountStudentWorkspace } from 'crypto-lab-hidden-bit/experiments';
import { MAC_EXERCISES } from './exercises';
import { EXTENSION_ATTACK_PYTHON, ORIGINAL_PYTHON_STARTER } from './lecture/solutions';
import { lectureExercises, type LectureAnswer } from './lecture/exercises';
import type { StudentExercise } from 'crypto-lab-hidden-bit/experiments';

export function mountMacChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    // The lecture-note games come first, so the panel opens on M1. The original
    // exercises (raw CBC-MAC and the CMAC control, both AES-256) follow in their own group.
    exercises: [...lectureExercises('weak'), ...MAC_EXERCISES.map((exercise) => ({
      ...exercise,
      python: {
        starter: ORIGINAL_PYTHON_STARTER,
        apiHint: 'def attack(oracle) -> dict[str, bytes] returns exactly {"message": message, "tag": tag}. oracle.tag(message) accepts 16–128 bytes in whole 16-byte blocks and returns 16 bytes; budget 8. The submitted message must be fresh.',
      },
      ...(exercise.worked ? { worked: { ...exercise.worked, pythonSource: EXTENSION_ATTACK_PYTHON } } : {}),
    }))] as StudentExercise<LectureAnswer>[],
    kind: 'Forge',
    level: 'Intermediate',
    goal: 'Write a Python forger, then measure how often the private verifier accepts a fresh message or ciphertext.',
    defaultGroup: 'Forge a tag (original exercises)',
    heading: 'Challenge',
    kicker: 'STUDENT-WRITTEN PYTHON',
    intro: 'Choose the oracle queries your attack needs, then return a fresh forgery for the private verifier to check. Each run measures the construction shown on the selected exercise card, so the result illustrates that construction’s specific weakness rather than a claim about every MAC. Start with a prediction, then compare the measured rate with the worked derivation.',
    badge: 'CLASSROOM WORKSPACE',
    rules: 'Each independent game uses a fresh secret key and a fresh copy of your program. The key stays fixed within a game. The original exercises use AES-256 and allow eight tag queries; each lecture-note card states its own primitive, key size, oracle, and query budget. In a message-forgery game you return { message, tag } and win only if the message was never sent to oracle.tag and its tag verifies. In a ciphertext-forgery game you return { ciphertext } and win only if decryption accepts it and oracle.encrypt never returned that exact ciphertext (A8 also returns the packet’s seq). Return the same dictionary shapes in Python. Going over the budget, throwing, returning the wrong shape, or exceeding the deadline ends the batch as an error, never a win. Statistics report the forgery success probability directly.',
    runtimeHint: 'Your Python runs in an isolated worker with a fresh namespace for every game. It receives only the oracles the exercise card lists (tag, encrypt, or public tools), never the key, verifier, or internal AES traces. A deadline stops an unfinished game. Code errors and interrupted games remain separate from completed wins and losses.',
    languages: ['python'],
    traceHint: 'The receiver checks your committed submission only after your program returns. The transcript below contains only the oracle queries and responses your program could see.',
    defaultTrials: 100,
    maxTrials: 1000,
    exportFilename: 'mac-race-challenge.json',
    pythonKit: { href: 'mac-race-python-kit.zip', label: 'Download the take-home Python kit (zip)' },
    worksheets: { student: 'worksheets/', instructor: 'worksheets/instructor.html' },
    classroom: {
      title: 'Classroom exercise: predict, forge, explain',
      steps: [
        'Write the exact winning condition. Explain why returning a tag on the same message you queried is a loss.',
        'Predict the success probability of your program and state the number and lengths of its tag queries.',
        'Implement your adversary. Step through one game, then run a complete batch and compare the forgery success rate with your calculation.',
        'Test a replay and a modified tag. Explain why the checker must reject both, for different reasons.',
        'Try the same strategy against the CMAC control. Identify the failed algebraic step; explain why a finite unsuccessful run does not establish security.',
      ],
      handIn: 'Submit your code, construction, query plan, prediction, completed/error/interrupted counts, measured forgery success rate, and explanation. The downloadable record retains your experiment settings and last completed transcript.',
      link: {
        href: 'https://github.com/systemslibrarian/crypto-lab-mac-race/blob/main/docs/attack-challenge.md',
        label: 'Open the worksheet and public instructor notes',
      },
    },
  });
}
