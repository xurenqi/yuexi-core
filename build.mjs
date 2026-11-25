import { copyFileSync, mkdirSync } from "node:fs";
mkdirSync("dist/server", {recursive:true});
copyFileSync("worker/index.mjs", "dist/server/index.js");
