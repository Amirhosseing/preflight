# Contributing

Thanks for helping improve Preflight Security Config.

## Reporting issues

- Use the issue templates for bugs, false positives, and adapter requests.
- Redact secrets from configs and command output.
- Report vulnerabilities privately through the Security tab, not a public issue.
- For adapter requests, link the upstream source file that contains the runtime
  validation rules and state the config format.

## Adding or changing rules

1. Verify the rule in the upstream product's source. Avoid inventing checks that
   the product does not enforce unless the finding is clearly marked as security
   hardening (like the weak client secret warning).
2. Record the upstream file/function in the rule's `Reference` field and update
   the adapter's `VerifiedVersion` when re-verifying against a new commit.
3. Add a failing test first, then the implementation, then make the test pass.
4. Add or update a valid and invalid fixture under
   `testdata/fixtures/<adapter>/` with matching `.rules` files.
5. Run:

```sh
gofmt -l .
go vet ./...
go test ./...
```

## Adding an adapter

1. Add a `<product>.go` file with a `Rules()` catalog and `Check...` function.
2. Register the adapter in `internal/preflight/engine.go` with its description,
   verified upstream version, source URL, default files, and check function.
3. Add adapter tests and golden fixtures.
4. Add an example under `examples/<adapter>/`.
5. Document it in `README.md` and regenerate/link the check catalog. (`preflight
   rules -adapter <name>` prints the current catalog.)

## Pull requests

- Keep changes focused and explain the runtime behavior being checked.
- Include tests and fixtures.
- Do not include real credentials or production configuration.
- By contributing, you agree that your contribution is licensed under the MIT
  License.
