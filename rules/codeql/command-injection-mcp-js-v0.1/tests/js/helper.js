// Synthetic case: a helper in another file that runs the command it is given. Never executed.
import { exec } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(exec);

export async function runCommand(command) {
  const { stdout } = await run(command); // expect: mcp
  return stdout;
}

export async function version() {
  const { stdout } = await run("node --version"); // no-alert
  return stdout;
}
