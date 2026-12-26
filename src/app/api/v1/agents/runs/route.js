// /v1/agents/runs — start and list agent runs on a nexus-p2p gateway (NSR-7).
// SECURITY: no CORS answer on purpose, unlike the model routes: a run can change project files (CWE-352).
import { handleRunCreate, handleRunList } from "@/sse/handlers/nexusAgentRuns.js";

export async function GET(request) {
  return await handleRunList(request);
}

export async function POST(request) {
  return await handleRunCreate(request);
}
