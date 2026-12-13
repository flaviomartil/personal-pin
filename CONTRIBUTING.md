# Contributing to personal-pin

Thanks for your interest in improving `personal-pin`! This guide explains how to set up the project, run the checks, pick an issue, and open a pull request.

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).

## Requirements

| Requirement | Details |
| :--- | :--- |
| **Node.js** | `>= 22.21.0` (see `engines` in `package.json`) |
| **openssl** | Must be on `PATH` (the daemon uses it to create the local CA) |
| **OS** | Linux or macOS. Windows is not supported (`setup` reports an unsupported platform on `win32`). |
| **Claude Code CLI** | `>= 2.1.293`, only needed to run the mod itself or to validate the plugin. Not needed to run the tests. |

These match the [Support & Requirements](README.md#support--requirements) table in the README.

The project has **no runtime or development dependencies**, so there is no install step.

## Setup

1. Fork [flaviomartil/personal-pin](https://github.com/flaviomartil/personal-pin) on GitHub.
2. Clone your fork and enter it:

   ```bash
   git clone https://github.com/<your-username>/personal-pin.git
   cd personal-pin
   ```

3. Check that your environment meets the requirements:

   ```bash
   node --version
   openssl version
   ```

4. Run the test suite:

   ```bash
   npm test
   ```

## Checks before opening a PR

Run the test suite:

```bash
npm test
```

It uses the built-in Node.js test runner (`"test": "node --test test/*.test.mjs"` in `package.json`) and currently passes with **41 tests**.

### Type-checking `hooks/register.ts` (optional)

The README documents these commands:

```bash
npx tsc --noEmit -p tsconfig.json
npx tsc --noEmit -p .claude-plugin/types/tsconfig.json
```

They need extra setup that is not part of the repository:

- TypeScript is not a dependency of the project. `npx tsc` on its own does not install the compiler, so install it first (for example `npm install --no-save typescript`).
- `.claude-plugin/types/` is gitignored and is generated locally by Claude Code `>= 2.1.293` when the mod is loaded via `claude --plugin-dir .`. Until that folder exists, `npx tsc --noEmit -p tsconfig.json` reports errors such as `Cannot find module 'claude-code'`, and the second command cannot find its config.

Because of this, `npm test` is the check that matters for pull requests.

## Project layout

```text
personal-pin/
├── .claude-plugin/
│   ├── marketplace.json      # Marketplace manifest
│   └── plugin.json           # Plugin manifest, network.hosts, and userConfig
├── bin/
│   └── pin-daemon.mjs        # Selective MITM proxy daemon and CLI
├── docs/
│   └── images/               # Screenshots embedded in README.md
├── hooks/
│   ├── hooks.json            # In-process hooks module entrypoint
│   └── register.ts           # session.start, prompt.submit, and /personal-pin hooks
├── test/
│   └── pin-daemon.test.mjs   # Automated test suite (node:test)
├── LICENSE
├── package.json
├── README.md
└── tsconfig.json
```

There is no build step: the daemon is plain ESM JavaScript and the hooks module is loaded by Claude Code.

## Coding style

- Match the surrounding code: ES modules with `node:` imports, 2-space indentation, and semicolons.
- Keep changes focused. Avoid drive-by reformatting of unrelated code.
- Keep user-facing CLI messages in English, as the existing CLI output is.
- Update the README when you change behavior, flags, or environment variables.

### Security-sensitive changes

`personal-pin` is a local proxy that handles account credentials. The [security model in the README](README.md#technical-reference) depends on the tests. Any change to **routing**, **credentials**, or the **control plane** must come with tests that cover the new or changed behavior. The same applies to SSRF checks, CA handling, and custom inference isolation.

## Picking an issue

Browse the [open issues](https://github.com/flaviomartil/personal-pin/issues). The labels tell you what to expect:

| Label | Meaning |
| :--- | :--- |
| `good first issue` | Small and well scoped, good for a first contribution. |
| `first-timers-only` | Saved for someone making their very first contribution here. |
| `help wanted` | The maintainer would like outside help. |
| `level: beginner` / `level: intermediate` / `level: advanced` | Expected difficulty. |
| `type: bug` / `type: docs` / `type: tests` / `type: ci` / `type: chore` | Kind of work. |
| `size: XS` / `size: S` / `size: M` | Expected size of the change. |

To claim an issue, leave a comment on it saying you want to work on it, and wait for the maintainer to confirm. If an issue is unclear, ask in the issue before starting.

## Pull request guidelines

1. Create a branch from `main` with a descriptive name, for example `docs/contributing-guide`, `test/parse-host-port`, or `fix/hud-flag`.
2. Keep the PR small and focused on one issue.
3. Add or update tests for behavior changes, and make sure `npm test` passes.
4. Link the issue in the PR description with `Closes #<issue>` so it closes when the PR is merged.
5. Describe what changed and how you tested it. Pasting the `npm test` summary is helpful.

## Security and privacy

- **Never paste credentials, OAuth tokens, API keys, or the contents of `.credentials.json`** (or any other credentials file) into issues, pull requests, logs, or screenshots. Redact them before sharing output.
- If you think you found a security vulnerability, do not post exploit details, credentials, or tokens in a public issue.

## License

`personal-pin` is licensed under the [MIT License](LICENSE). By submitting a contribution, you agree that it will be licensed under the same terms.
