import type { Socket } from "node:net";
import { withFleetReadBroker } from "./upgrade-read-channel.js";
import { runGovernedUpgradeCommand, runPilotCiCommand } from "./upgrade-runtime.js";

type FleetReadCommand =
  | { kind: "dry-run"; requestPath: string; json?: boolean }
  | { kind: "pilot-ci"; requestPath: string; mergedCommit: string; json?: boolean };

/** Trusted launch entry. The caller hands in the established local socket and prints only after this returns. */
export async function runFleetReadCommand(socket: Socket, signal: AbortSignal, command: FleetReadCommand) {
  const options = { ...(command.json === undefined ? {} : { json: command.json }) };
  return withFleetReadBroker(socket, signal, () => command.kind === "dry-run"
    ? runGovernedUpgradeCommand(command.requestPath, options)
    : runPilotCiCommand(command.requestPath, command.mergedCommit, options));
}
