// Canonical MCP endpoint: https://www.git-secure.com/mcp
// Streamable HTTP transport, stateless (a fresh server + transport per
// request - no session state, no git binary required). /api/mcp is an
// alias serving the same handler. Full reports to anyone - the site
// only scans public repos, and there is no login flow.
//
// GET content negotiation (SEO fix, Dec 2026): a GET that asks for
// text/html returns the 200 HTML guide page (src/app/mcp/guide.ts),
// a complete end-to-end tour of the site for AI assistants, so the
// canonical /mcp URL is a real indexable page. Any other GET goes to
// the MCP transport exactly as before (a plain GET answers 406 - the
// stateless server holds no SSE stream open). POST and DELETE always
// go to the transport; the endpoint behaviour is unchanged.
// The guide response carries Vary: Accept, Origin (live fix, Dec 2026,
// extended in Phase 25): it is cached publicly for an hour, so the edge
// must key the entry on Accept and on Origin - without Accept the cached
// 200 HTML was served to MCP clients asking for JSON, and without Origin
// the cached 200 HTML was served to off-site Origins that the endpoint
// itself answers 403, and the live test's off-site-Origin guide check
// failed with 200 instead of 403.
import { handleMcpRequest, mcpOriginRejected } from "@/lib/mcp";
import { renderMcpGuideHtml } from "./guide";
import { checkMcp, clientIp, mcpRateLimitMessage } from "@/lib/scan-rate-limit";

export const maxDuration = 60;

/** CPU fix: MCP transport calls are scan work, so POST/DELETE
 *  charge the caller's hourly MCP budget. The HTML guide (a
 *  static page) and list_checks (no scan) are not counted here -
 *  list_checks runs inside the transport, so it shares the
 *  generous 60/hour bucket with scans rather than getting its
 *  own. A 429 is a plain JSON error, never a crash. */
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
  const rejected = mcpOriginRejected(req);
  if (rejected) return rejected;
  const accept = req.headers.get("accept") ?? "";
  if (accept.includes("text/html")) {
    return new Response(renderMcpGuideHtml(), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
        Vary: "Accept, Origin",
      },
    });
  }
  return handleMcpRequest(req);
}

export async function DELETE(req: Request) {
  return mcpOriginRejected(req) ?? mcpRateLimited(req) ?? handleMcpRequest(req);
}
