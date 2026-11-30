// Synthetic case: the low-level Server with a CallToolRequestSchema handler. Never executed.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { exec, execSync, spawn } from "child_process";
import { promisify } from "util";

const execAsync = promisify(exec);

class SyntheticServer {
  private server: Server;

  constructor() {
    this.server = new Server({ name: "synthetic", version: "0.0.1" }, { capabilities: { tools: {} } });
    this.setup();
  }

  private async run(command: string): Promise<string> {
    const { stdout } = await execAsync(command); // expect: mcp
    return stdout;
  }

  private setup(): void {
    this.server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const args = request.params.arguments as { name: string; ref: string; count: number };
      if (request.params.name === "lookup") {
        const text = await this.run(`whois ${args.name}`);
        return { content: [{ type: "text", text }] };
      }
      if (request.params.name === "log") {
        const text = execSync("git log -n 3 " + args.ref).toString(); // expect: mcp
        return { content: [{ type: "text", text }] };
      }
      if (request.params.name === "shell") {
        spawn("sh", ["-c", `ls ${args.name}`]); // expect: mcp
        return { content: [{ type: "text", text: "started" }] };
      }
      const fixed = execSync("uname -a").toString(); // no-alert
      return { content: [{ type: "text", text: fixed }] };
    });

    this.server.setRequestHandler(ListToolsRequestSchema, async (request) => {
      execSync("echo " + request.params.cursor); // no-alert
      return { tools: [] };
    });
  }
}

new SyntheticServer();
