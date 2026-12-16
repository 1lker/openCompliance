// Writes Brotli (.br) and gzip (.gz) copies of the built text assets, which the server sends as
// they are to browsers that accept them, so it never compresses the large bundle per request.
import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompress, constants, gzip } from "node:zlib";
import { promisify } from "node:util";

const assets = fileURLToPath(new URL("../dist/assets/", import.meta.url));
const compressible = /\.(?:js|css|svg|json|txt|html)$/;
/** Smaller files gain less than the round trip a compressed copy can save. */
const minimumBytes = 1024;
const brotli = promisify(brotliCompress);
const gzipAsync = promisify(gzip);

let written = 0;
for (const name of await readdir(assets)) {
  if (!compressible.test(name)) continue;
  const path = join(assets, name);
  // Read once and measure what was read: a size taken by a separate stat could describe another file.
  const source = await readFile(path);
  if (source.length < minimumBytes) continue;
  const [br, gz] = await Promise.all([
    brotli(source, {
      params: {
        [constants.BROTLI_PARAM_QUALITY]: 11,
        [constants.BROTLI_PARAM_SIZE_HINT]: source.length,
      },
    }),
    gzipAsync(source, { level: 9 }),
  ]);
  // A copy that is not smaller is left out, and the original is sent.
  if (br.length < source.length) await writeFile(`${path}.br`, br);
  if (gz.length < source.length) await writeFile(`${path}.gz`, gz);
  written += 1;
}
console.log(`Precompressed ${written} assets`);
