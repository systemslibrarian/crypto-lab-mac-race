/** Predeclared statistical gates reviewed independently before product runs. */
export type AcceptanceSurface = 'browser' | 'unit' | 'kit' | 'cli';
export interface IntegerPlan { readonly trials: number; readonly minimumWins: number; readonly maximumWins: number }

export function referencePlan(ref: string, surface: AcceptanceSurface): IntegerPlan {
  if (ref === 'A8') {
    const trials = surface === 'unit' ? 800 : 600;
    return { trials, minimumWins: surface === 'unit' ? 136 : 93, maximumWins: trials };
  }
  return { trials: 200, minimumWins: surface === 'unit' ? 191 : surface === 'kit' ? 194 : 200, maximumWins: 200 };
}

export function zeroControlPlan(ref: string, surface: AcceptanceSurface): IntegerPlan {
  return { trials: surface === 'kit' && ref === 'A8' ? 600 : 200, minimumWins: 0, maximumWins: 0 };
}

export function independentWilson(wins: number, trials: number): readonly [number, number] {
  const z = 1.959963984540054;
  const estimate = wins / trials;
  const scale = 1 + z * z / trials;
  const middle = (estimate + z * z / (2 * trials)) / scale;
  const radius = z * Math.sqrt(estimate * (1 - estimate) / trials + z * z / (4 * trials * trials)) / scale;
  return [Math.max(0, middle - radius), Math.min(1, middle + radius)];
}
