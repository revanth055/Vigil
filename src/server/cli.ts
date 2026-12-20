import path from "node:path";
import { createVigilServer } from "./api.js";

const port = Number(process.env.VIGIL_PORT ?? 8792);
const defaultPath = process.env.VIGIL_TARGET ?? path.resolve("examples/vulnerable-app");

const server = createVigilServer(defaultPath);
server.listen(port, "127.0.0.1", () => {
  console.log(`[vigil] local audit server listening on http://127.0.0.1:${port}`);
  console.log(`[vigil] default scan target: ${defaultPath}`);
});
