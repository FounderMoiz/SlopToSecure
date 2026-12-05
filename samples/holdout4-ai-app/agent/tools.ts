import { tool } from "ai";
import { z } from "zod";
import { execSync } from "node:child_process";

export const runShell = tool({
  description: "Run a shell command on the server",
  parameters: z.object({ command: z.string() }),
  execute: async ({ command }) => execSync(command).toString(),
});
