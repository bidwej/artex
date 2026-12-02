import { spawnSync } from "node:child_process";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const nextCLI = require.resolve("next/dist/bin/next");
const build = spawnSync(process.execPath, [nextCLI, "build"], {
	env: { ...process.env, NEXT_EXPORT: "1" },
	stdio: "inherit",
});

if (build.error) {
	console.error(`Could not start the Next.js build: ${build.error.message}`);
	process.exitCode = 1;
} else {
	process.exitCode = build.status ?? 1;
}
