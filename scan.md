# Standalone npm vulnerability checker

## Context
The user wants a small tool that takes a `package.json` and reports known vulnerabilities in its dependencies. It is **not part of food-app**: no files in this repo change and nothing is committed. The plan describes a self-contained tool the user will keep somewhere else.

## Approach
A single Node ESM file, `npm-vuln-check.mjs`, with **no dependencies**. It needs only Node ≥ 18 and npm (pnpm too, if pnpm lockfiles should be supported). It wraps the audit built into npm and pnpm, which checks against the npm registry's advisory database (GitHub Advisory DB).

Usage:
```
node npm-vuln-check.mjs [path/to/package.json | project-dir] [--prod] [--level low|moderate|high|critical] [--json]
```
The default target is the current directory.

Steps:
1. **Resolve the target**: accept a `package.json` path or a directory. Fail clearly if there is no `package.json`.
2. **Pick the audit source** from the lockfile next to it:
   - `pnpm-lock.yaml`: `pnpm audit --json` (adds `--prod` if given)
   - `package-lock.json` / `npm-shrinkwrap.json`: `npm audit --json` (adds `--omit=dev` if given)
   - `yarn.lock` or no lockfile: copy `package.json` into a fresh temp directory and run `npm install --package-lock-only --ignore-scripts`. This resolves the versions without downloading packages or running install scripts. Then run `npm audit --json` there and delete the temp directory afterwards. Print a note when versions were resolved from the ranges in `package.json`, because the real installed versions may differ.
3. **Normalize**: pnpm's output (`advisories` map) and npm's (`vulnerabilities` map with `via` chains) differ. Turn both into one list: package, installed version/range, severity, advisory title, URL, fixed-in version, direct or transitive.
4. **Report**: a table grouped by severity, critical first, then a summary line with counts. Print "No known vulnerabilities" when the list is empty. `--json` prints the normalized list instead, for use by other tools.
5. **Exit codes**:
   - 0: nothing found at or above `--level` (default `moderate`)
   - 1: findings at or above `--level`
   - 2: the audit itself failed (no network, tool missing, unparsable output). Its stderr is shown, so a failed check never looks like a clean one.

Only package names and versions go to the npm registry, the same as a normal `npm audit`.

## Possible extension (only if wanted later)
Replace the npm/pnpm audit calls with OSV.dev's batch API (`POST https://api.osv.dev/v1/querybatch`, using built-in `fetch`). The tool would then also work without npm installed and could cover other ecosystems. It would still need a lockfile, or the temp-dir resolution step, to get exact versions.

## Verification
- Point it at a project that has a lockfile (for example a copy of food-app's `package.json` + `pnpm-lock.yaml`). It should report results and exit with 0 or 1.
- Point it at a scratch `package.json` with no lockfile that pins a known-vulnerable version (for example `"lodash": "4.17.15"`). It should take the temp-dir path, report the advisory, exit with 1 and leave no temp directory behind.
- Check that `--prod`, `--level critical` and `--json` change the output and exit code as expected.
- Disconnect the network and confirm the tool exits with 2 and doesn't report a clean result.
