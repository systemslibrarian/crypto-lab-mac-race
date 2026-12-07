import { mountStudentWorkspace } from 'crypto-lab-hidden-bit/experiments';
import { MAC_EXERCISES } from './exercises';

export function mountMacChallenge(panel: HTMLElement): void {
  mountStudentWorkspace(panel, {
    exercises: MAC_EXERCISES,
    heading: 'Attack Challenge: write a MAC forger',
    kicker: 'STUDENT-WRITTEN ADVERSARIES',
    intro: 'Choose your tag queries, submit a fresh message and tag, and test whether the real verifier accepts. Start with a prediction, then compare your code with the public worked example.',
    badge: 'CLASSROOM WORKSPACE',
    rules: 'Each independent game uses a fresh secret AES-256 key and a fresh copy of your program. The key stays fixed within a game. You may make at most eight tag queries, then submit one message–tag pair. You win only if the message was never queried and its tag verifies. Statistics report the probability of that fresh-message forgery directly.',
    runtimeHint: 'Your code runs in a separate fresh worker for each game. It receives only tag(message), never the key, verifier, or internal AES traces. A two-second time limit stops an unfinished game. Code errors and interrupted games remain separate from completed wins and losses.',
    traceHint: 'The receiver checks your committed submission only after your program returns. The transcript below contains only the tag queries and responses your program could see.',
    defaultTrials: 100,
    maxTrials: 1000,
    exportFilename: 'mac-race-attack-challenge.json',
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
