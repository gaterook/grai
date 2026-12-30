# Working on GRAI

These rules are for AI agents and people who change this repository. Read `README.md` first, and the README of a folder you change.

## Language

Write all repository content in English: documentation, comments, commit messages and pull request text. Chat replies may follow the person's language.

## Security

GRAI holds credentials and runs calls for AI apps. For every change, name who may perform each sensitive action and check it where the action runs. Treat input from AI apps, connectors, pages and files as untrusted. Keep secrets out of logs, errors, test output and the repository. When a check cannot be made, refuse the action and say why. When you change such a boundary, add tests for refused access, tampering and stale data.

## Tests

Only the tests of the most important functions are on by default. `go run ./scripts/test` runs the ones that `scripts/essential-tests.json` names. A build or a merge needs no others. A release also tests all connectors. Every other test is off until the code that it covers changes. Then you run it yourself.

- After a change, run all tests of the packages and files you changed, and the tests of code that relies on a behavior you changed. The usual run does not do this for you.
- Test connectors only for a release, where `scripts/release/test.sh` does it, or after a change in a connector or in the code that connectors share. Run the Java tests only after a change in `jvm/`.

What to run after a change:

| Changed | Run |
| --- | --- |
| A package of the main module | `CGO_ENABLED=0 go test ./internal/store` |
| The Keychain code in `internal/vault` | `CGO_ENABLED=1 go test ./internal/vault/...` on macOS |
| How the daemon gives up the macOS permissions of other apps, `internal/disclaim` | `CGO_ENABLED=1 go test ./internal/disclaim` on macOS |
| A connector in `workers/` | `go test ./workers/vector`, or `go test ./...` in its folder if it has its own `go.mod` |
| Code that connectors share: `internal/worker`, `internal/gpp`, `workers/internal` | `go run ./scripts/test connectors` |
| How connectors are packaged, their tools or contracts | `bash scripts/build.sh`, then `bash scripts/check-go-connectors.sh` |
| A Java module | `mvn -f jvm/pom.xml -pl modules/duckdb -am test` |
| `ui/` | `node --test ui/test/*.mjs` and `go test ./ui ./internal/web` |
| `scripts/release/` | `python3 -B -m unittest discover -b -s scripts/release` |
| Goroutines, locks or channels | `go test -race` for that package |

What else applies:

- Run the usual set once before a merge or a build, on the merged tree. Do not repeat it when nothing has changed since.
- A new test stays out of the list. Add one only if its failure means that data is lost or leaked, that something happens without the person's permission, or that a main function does not work: the start, setting up a connection, a call with its approval, connecting an AI app, sharing, installation or updates. Look first for a listed test that it can replace. The run has to stay under half a minute on an idle computer.
- A listed test must pass in a clean clone, without Java, Docker, a network or an earlier build. A listed test that is skipped, renamed or removed fails the run, so change the list too.
- Run `go run ./scripts/test all` only after an upgrade of Go or of a shared dependency, or when the person asks for it. The same goes for the **full** option of a manual GitHub Actions run, which adds the race detector and all 469 tools.
- On macOS a test must not make the system ask the person for a permission. `CGPreflightPostEventAccess` and `CGPreflightScreenCaptureAccess` answer without a question, accessibility calls do not. Never let a signed `grai` of a test reach the local network: a refusal could count for the installed GRAI. Start it with `GRAI_KEYSTORE=file` and a `GRAI_HOME` of its own.
- Do not add `-count=1` by habit. It turns off Go's cache of results.
- Run one full test run at a time on a computer.

## Builds, caches and temporary files

Keep everything that a build, a test or an agent writes in the ignored folders of this repository. Do not write to `~/.cache`, elsewhere in the home folder or to the system's temporary folder.

- `/dist/` holds the output of `scripts/build.sh` and `scripts/release.sh`. `/build/` holds the work folders of the scripts, which remove them when they end. `/.cache/` holds caches. `/ai/` holds notes, scratch scripts, downloads, test homes and one-off builds.
- A new script makes its work folder with `mktemp -d "$PWD/build/<name>.XXXXXXXX"` and removes it in an `EXIT` trap.
- To keep Go's build cache here too, set `GOCACHE` to `.cache/go-build` of the main checkout. Its worktrees can share it.
- Go tests use `t.TempDir()`. A test that needs a short path, such as one with a Unix socket, may use a folder in `/tmp` and removes it when it ends. A helper process that ends with `os.Exit` skips deferred calls, so it must not create a folder of its own.
- The Windows check of a release puts one transfer file into `~/Downloads`, because the guest may see no other folder, and removes it when it ends.
- Never commit anything in `ai/` and never remove its ignore rule. Check the staged files before every commit.
- Create worktrees inside the repository, in `.claude/worktrees/` or `ai/`. When the commits of a worktree you created are merged and nothing runs in it, remove it with `git worktree remove`. Its branch stays.
- A release in `dist/releases/` takes about 2.6 GB. Ask the person before you delete one.

## Releases

Installed copies learn about a new version only from `https://grai.gaterook.com/update/manifest.json`. A release is not finished before the site serves the manifest of the new version there.

- `scripts/release.sh publish` puts it there after the release is public and verified. Check it afterwards over HTTPS: the file has to name the new version.
- If that step failed, run `publish` again, or the command that it printed if `main` has moved. Never edit the file by hand. Never point it to a version whose release is not public and verified, and never to an older one.
- Only this script and the publishing of the site push to `gh-pages`, and never with force.
- Publishing needs the person's word, as described under Git.

## Git

Keep the person's changes. Do not rewrite history or clean unrelated files. A request to merge covers the named local branch. Push, tag or publish only when the person asks for it.
