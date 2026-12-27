#!/usr/bin/env node
import { processTerminal, run } from "./cli/run";

void run(process.argv.slice(2), processTerminal()).then((code) => {
  process.exitCode = code;
});
