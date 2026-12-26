// Port of find_wrapper (rtk/src/cmds/system/pipe_cmd.rs:89-128)
// Group by parent dir, show basenames. Unlike upstream (10 names/dir, 20 dirs) nothing is
// capped: the gateway keeps no copy of the original, so a dropped name is lost to the model.

export function find(input) {
  const lines = input.split("\n").filter(l => l.trim());
  if (lines.length === 0) return input;

  const byDir = new Map();

  for (const path of lines) {
    // Accept both Unix ("/a/b") and Windows ("C:\a\b") separators
    const lastSep = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
    let dir;
    let basename;
    if (lastSep === -1) {
      dir = ".";
      basename = path;
    } else {
      // Rust: PathBuf::from(path).parent().display() + file_name().display()
      dir = path.slice(0, lastSep) || "/";
      basename = path.slice(lastSep + 1);
    }
    if (!byDir.has(dir)) byDir.set(dir, []);
    byDir.get(dir).push(basename);
  }

  // Rust: dirs.sort_by_key(|(d, _)| d.clone())
  const dirs = Array.from(byDir.keys()).sort();
  let out = `${lines.length} files in ${dirs.length} dirs:\n\n`;

  for (const dir of dirs) {
    const files = byDir.get(dir);
    const dirLabel = dir.replace(/\\/g, "/");
    out += `${dirLabel}/  (${files.length})\n`;
    for (const f of files) out += `  ${f}\n`;
  }

  return out;
}

find.filterName = "find";
