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
import { handleMcpRequest } from "@/lib/mcp";
import { renderMcpGuideHtml } from "./guide";

export const maxDuration = 60;

export async function POST(req: Request) {
  return handleMcpRequest(req);
}

export async function GET(req: Request) {
  const accept = req.headers.get("accept") ?? "";
  if (accept.includes("text/html")) {
    return new Response(renderMcpGuideHtml(), {
      status: 200,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=3600",
      },
    });
  }
  return handleMcpRequest(req);
}

export async function DELETE(req: Request) {
  return handleMcpRequest(req);
}
