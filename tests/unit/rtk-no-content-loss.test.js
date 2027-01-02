// Regression tests: the token saver must not lose source code, file names or test output.
// The gateway keeps no copy of what it shortens, so anything dropped here is gone for the
// model, which may then edit code from a wrong picture of the file (CWE-436).
// Inputs are generated in the test; no network and no files outside the repository.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { compressMessages } from "../../open-sse/rtk/index.js";
import { autoDetectFilter } from "../../open-sse/rtk/autodetect.js";

/** Sends one shell result through the real entry point and returns what the model reads. */
function throughSaver(content, command = "cat src/file.js") {
  const body = {
    messages: [
      { role: "assistant", tool_calls: [{ id: "a", type: "function", function: { name: "bash", arguments: JSON.stringify({ command }) } }] },
      { role: "tool", tool_call_id: "a", content },
    ],
  };
  compressMessages(body, true);
  return body.messages[1].content;
}

describe("rtk: source code is never taken for a file list", () => {
  it("keeps a 260-line source file with a comment on every line", () => {
    const source = Array.from({ length: 260 }, (_, i) => `export const changed${i} = 0 // rewritten line ${i}`).join("\n");
    expect(throughSaver(source)).toBe(source);
  });

  it.each([
    ["import lines", (i) => `import { thing${i} } from "../lib/thing${i}.js";`],
    ["unquoted imports", (i) => `import some/package${i}`],
    ["line comments", (i) => `// see docs/page${i}.md`],
    ["hash comments", (i) => `# see docs/page${i}.md`],
    ["indented list", (i) => `  src/dir${i}/file.js`],
    ["markup", (i) => `<li>part ${i}</li>`],
    ["prose", (i) => `Use the and/or form in case ${i}`],
  ])("leaves %s alone", (_name, line) => {
    const source = Array.from({ length: 80 }, (_, i) => line(i)).join("\n");
    expect(throughSaver(source)).toBe(source);
  });

  it("checks past the first kilobyte", () => {
    const text = [...Array.from({ length: 60 }, (_, i) => `src/dir/file-${i}.js`), "const secretOfTheFile = 42;"].join("\n");
    expect(throughSaver(text)).toBe(text);
  });

  it("keeps this repository's own import-heavy files", () => {
    for (const file of ["open-sse/executors/index.js", "src/sse/services/auth.js", "src/lib/oauth/providers/index.js"]) {
      const source = readFileSync(new URL(`../../${file}`, import.meta.url), "utf8");
      const out = throughSaver(source);
      for (const line of source.split("\n")) expect(out).toContain(line.trim());
    }
  });
});

describe("rtk: file lists are shortened without losing a name", () => {
  it("keeps every file and folder of a long list", () => {
    const paths = Array.from({ length: 30 }, (_, d) => Array.from({ length: 15 }, (_, f) => `src/a-long-folder-name/part-${d}/file-${d}-${f}.ts`)).flat();
    const out = throughSaver(paths.join("\n"), "find src -type f");
    expect(out.length).toBeLessThan(paths.join("\n").length);
    // Rebuild the list from the grouped form: nothing may be missing or invented.
    const rebuilt = [];
    let dir = "";
    for (const line of out.split("\n").slice(2)) {
      const head = line.match(/^(\S.*)\/ {2}\(\d+\)$/);
      if (head) dir = head[1];
      else if (line.startsWith("  ")) rebuilt.push(`${dir}/${line.slice(2)}`);
    }
    expect(rebuilt.sort()).toEqual([...paths].sort());
  });

  it("still recognises route folders with brackets and absolute paths with spaces", () => {
    expect(autoDetectFilter("app/(dash)/[id]/page.tsx\napp/(dash)/a.tsx\napp/b.tsx")?.filterName).toBe("find");
    expect(autoDetectFilter("./my docs/a.md\n./my docs/b.md\n/opt/some app/c")?.filterName).toBe("find");
  });

  it("keeps every result of a search list", () => {
    const names = Array.from({ length: 40 }, (_, i) => `- src/components/shared/item-${i}.tsx`);
    const out = throughSaver([`Result of search in 'src' (total 40 files):`, ...names].join("\n"), "glob");
    for (let i = 0; i < 40; i++) expect(out).toContain(`item-${i}.tsx`);
  });
});

describe("rtk: go test output of tests without a verdict", () => {
  const event = (e) => JSON.stringify({ Package: "example/p", ...e });

  it("keeps what a test printed when its package failed before the test ended", () => {
    const out = throughSaver([
      event({ Action: "run", Test: "TestCrash" }),
      ...Array.from({ length: 12 }, (_, i) => event({ Action: "output", Test: "TestCrash", Output: `diagnostic ${i}\n` })),
      event({ Action: "fail" }),
    ].join("\n"), "go test -json ./...");
    expect(out).toContain("[no result] TestCrash");
    for (let i = 0; i < 12; i++) expect(out).toContain(`diagnostic ${i}`);
  });

  it("still drops the output of tests that passed", () => {
    const out = throughSaver([
      ...Array.from({ length: 12 }, () => event({ Action: "output", Test: "TestFine", Output: "chatter\n" })),
      event({ Action: "pass", Test: "TestFine" }),
      event({ Action: "output", Test: "TestBad", Output: "want 1 got 2\n" }),
      event({ Action: "fail", Test: "TestBad" }),
      event({ Action: "fail" }),
    ].join("\n"), "go test -json ./...");
    expect(out).toContain("want 1 got 2");
    expect(out).not.toContain("chatter");
  });
});
