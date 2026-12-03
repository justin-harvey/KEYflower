// Side-effect import for entry points (the CLI): print a one-line reason and
// exit 1 on an unsupported runtime, instead of a stack trace. Must be the FIRST
// import of the entry point so it evaluates before anything else. Libraries use
// assertRuntime() (throws) instead, so importing them never kills the process.
import { runtimeProblems, MIN_NODE_MAJOR } from "./runtime.mjs";

const problems = runtimeProblems();
if (problems.length) {
  console.error(
    `kf: KEYflower needs Node ${MIN_NODE_MAJOR}+ with OpenSSL 3.5 (ML-KEM / ML-DSA). ` +
    `This is Node ${process.versions.node} with OpenSSL ${process.versions.openssl}: ${problems.join("; ")}.`
  );
  process.exit(1);
}
