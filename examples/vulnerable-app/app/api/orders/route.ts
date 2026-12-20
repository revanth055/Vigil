// R07: API route handler with no auth check (needs-review)
// R08: permissive CORS * with credentials: true
// R10: raw SQL string interpolation with request input
export async function POST(req: Request, db: { query: (sql: string) => Promise<unknown> }) {
  const body = (await req.json()) as { orderId: string };
  const rows = await db.query(`SELECT * FROM orders WHERE id = '${body.orderId}'`);
  return new Response(JSON.stringify({ rows }), {
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Credentials": "true"
    }
  });
}
