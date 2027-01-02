// /v1/agents/runs/{id} — state and answer of one agent run (NSR-7). Ownership is checked in the handler.
import { handleRunCall } from "@/sse/handlers/nexusAgentRuns.js";

export async function GET(request, { params }) {
  const { id } = await params;
  return await handleRunCall(request, id);
}
