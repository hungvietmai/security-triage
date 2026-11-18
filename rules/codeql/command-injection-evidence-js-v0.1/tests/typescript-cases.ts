// Synthetic test data for the CWE-78 JavaScript evidence pack js-0.1, TypeScript forms. Never
// executed. Markers as in cases.js.
import { exec } from 'child_process';

function tsNumberCast(input: string) { exec('kill ' + (Number(input) as number)); } // proven
tsNumberCast('1');
function tsNonNullNumber(input: string) { exec('kill ' + (+input)!); } // proven
tsNonNullNumber('1');

export function tsStringCast(input: unknown) { exec('ls ' + (input as string)); } // kept
export function tsNonNull(input?: string) { exec('ls ' + input!); } // kept
export function tsSatisfies(input: string) { exec(('ls ' + input) satisfies string); } // kept
