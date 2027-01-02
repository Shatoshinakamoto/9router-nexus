// /v1/agents/runs/{id}/{events|tools|approvals|cancel|artifacts} (NSR-7). The handler allow-lists action and method.
import { handleRunCall } from "@/sse/handlers/nexusAgentRuns.js";

async function call(request, { params }) {
  const { id, action } = await params;
  return await handleRunCall(request, id, action);
}

export { call as GET, call as POST };
