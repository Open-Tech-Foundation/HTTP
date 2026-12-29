// The server both clients talk to: Node's own, so that it is neither's. HTTP/1.1
// in the clear on the first port, HTTP/2 over TLS on the second.
//
//   node server.mjs <port> <port> <cert.pem> <key.pem>
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createSecureServer } from "node:http2";
import { gzipSync } from "node:zlib";

const [h1, h2, cert, key] = process.argv.slice(2);

// The same as `text` in src/lib.rs.
const lines = Array.from({ length: 100_000 }, (_, i) => `line ${(i * 7919) % 100_003}\n`);
const gzipped = gzipSync(lines.join(""));

function answer(request, response) {
  if (request.url === "/gzip") {
    response.setHeader("content-type", "text/plain");
    response.setHeader("content-encoding", "gzip");
    response.end(gzipped);
    return;
  }
  if (request.method !== "POST") {
    response.setHeader("content-type", "text/plain");
    response.end("Hello, World!");
    return;
  }
  let received = 0;
  request.on("data", (chunk) => (received += chunk.length));
  request.on("end", () => {
    response.setHeader("content-type", "text/plain");
    response.end(String(received));
  });
}

createServer({ keepAliveTimeout: 60_000 }, answer).listen(Number(h1), "127.0.0.1");
createSecureServer(
  {
    cert: readFileSync(cert),
    key: readFileSync(key),
    settings: { maxConcurrentStreams: 1000 },
  },
  answer,
).listen(Number(h2), "127.0.0.1");
