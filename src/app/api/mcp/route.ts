// Alias for the canonical MCP endpoint (/mcp). Same handler, same
// stateless Streamable HTTP transport, full reports to anyone. Document
// /mcp as canonical; this alias exists for clients that expect /api/*.
import { handleMcpRequest, mcpOriginRejected } from "@/lib/mcp";
import { checkMcp, clientIp, mcpRateLimitMessage } from "@/lib/scan-rate-limit";

export const maxDuration = 60;

/** CPU fix: same transport-level budget as the canonical /mcp
 *  route - POST/DELETE charge the caller's hourly MCP budget. */
function mcpRateLimited(req: Request): Response | null {
  const decision = checkMcp(clientIp(req));
  if (decision.allowed) return null;
  return new Response(
    JSON.stringify({
      error: mcpRateLimitMessage(decision.retryAfterSeconds),
      kind: "rate-limit",
      retryAfterSeconds: decision.retryAfterSeconds,
    }),
    {
      status: 429,
      headers: { "Content-Type": "application/json", "Retry-After": String(decision.retryAfterSeconds) },
    },
  );
}

export async function POST(req: Request) {
  return mcpOriginRejected(req) ?? mcpRateLimited(req) ?? handleMcpRequest(req);
}

export async function GET(req: Request) {
  return mcpOriginRejected(req) ?? handleMcpRequest(req);
}

export async function DELETE(req: Request) {
  return mcpOriginRejected(req) ?? mcpRateLimited(req) ?? handleMcpRequest(req);
}
