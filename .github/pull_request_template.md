## Summary

- Target branch: `main` (Trunk-Based Development; no `dev` branch)

## Tests

- [ ] `go test -race ./...`
- [ ] `GOOS=windows GOARCH=amd64 go test -c ./internal/catalog ./internal/repository/local ./internal/gateway`
- [ ] `GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml`
- [ ] `CGO_ENABLED=0 go build -o /tmp/knote-pr ./cmd/knote && scripts/smoke_permissioned_binary.sh --bin /tmp/knote-pr --timeout 180`

## Notes
