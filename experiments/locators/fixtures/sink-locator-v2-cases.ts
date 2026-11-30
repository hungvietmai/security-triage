// Synthetic test data for sink-locator-v2-javascript.yaml, import forms. Never executed.
// A line ending in "// locate" must be reported as a child_process call;
// a line ending in "// skip" must not.
import { exec, type ExecOptions } from 'child_process';
import { execFile as importedFile } from 'node:child_process';
import { promisify } from 'util';
import * as util from 'util';
import { readFile } from 'fs';

const execAsync = promisify(exec);
const importedFileAsync = util.promisify(importedFile);
const readFileAsync = promisify(readFile);

export async function runCommand(command: string, options?: ExecOptions) { return await execAsync(command, options); } // locate
export async function runFile(file: string) { return importedFileAsync('ls', [file]); } // locate
export const arrow = async (name: string) => execAsync(`npm view ${name} versions --json`); // locate
export function plainImport(command: string) { exec(command); } // locate
export function notChildProcess(path: string) { return readFileAsync(path); } // skip
