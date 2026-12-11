/**
 * Render the Open Graph card, website/og-image.svg, to website/public/og.png (1200 × 630), in headless Chrome.
 *
 *   npm run og:image
 *
 * The SVG names Geist and Geist Mono; this script loads both from the website's @fontsource packages, so the PNG never
 * depends on the fonts installed on the machine. Set CHROME_PATH if Chrome is not on the path as `google-chrome`.
 */
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
const require = createRequire(`${root}package.json`);
const source = `${root}og-image.svg`;
const target = `${root}public/og.png`;

const font = async (family: string, file: string) => {
	const bytes = await readFile(require.resolve(file));
	return `@font-face { font-family: "${family}"; font-weight: 100 900; src: url(data:font/woff2;base64,${bytes.toString("base64")}) format("woff2"); }`;
};

const css = [
	await font("Geist Variable", "@fontsource-variable/geist/files/geist-latin-wght-normal.woff2"),
	await font("Geist Mono Variable", "@fontsource-variable/geist-mono/files/geist-mono-latin-wght-normal.woff2"),
	"html, body { margin: 0; background: #08090a; } svg { display: block; }",
].join("\n");

const svg = await readFile(source, "utf8");
const dir = await mkdtemp(join(tmpdir(), "og-image-"));
try {
	const page = join(dir, "og.html");
	await writeFile(page, `<!doctype html><html><head><style>${css}</style></head><body>${svg}</body></html>`);
	// The window is the card: the screenshot is exactly 1200 × 630. The time budget lets the embedded fonts load.
	execFileSync(
		process.env.CHROME_PATH ?? "google-chrome",
		[
			"--headless=new",
			"--disable-gpu",
			"--hide-scrollbars",
			"--force-device-scale-factor=1",
			"--window-size=1200,630",
			"--virtual-time-budget=2000",
			`--screenshot=${target}`,
			`file://${page}`,
		],
		{ stdio: "ignore" },
	);
	console.log(`Wrote ${target}`);
} finally {
	await rm(dir, { recursive: true, force: true });
}
