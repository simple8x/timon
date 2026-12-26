import { readFileSync } from 'node:fs';

/** Read the same JSON configuration a CLI sees: inline on Unix or supplied as a file on Windows. */
export function readJsonArgument(argument: string): unknown {
  return JSON.parse(argument.trimStart().startsWith('{') ? argument : readFileSync(argument, 'utf8'));
}
