## Summary

- Target branch: `main` (Trunk-Based Development; no `dev` branch)

## Tests

- [ ] `KNOTE_KAG_FAKE=1 go test ./...`
- [ ] `GOTOOLCHAIN=go1.25.12 go run github.com/openfga/cli/cmd/fga@v0.7.17 model test --tests internal/authz/model/authorization.fga.yaml`
- [ ] `python3 -m unittest discover -s adapters/kag -p '*test*.py'`
- [ ] `python3 tests/smoke/permissioned_graph_real_smoke.py --self-test`
- [ ] `CGO_ENABLED=0 go build -o /tmp/knote-pr ./cmd/knote && scripts/smoke_permissioned_binary.sh --bin /tmp/knote-pr --timeout 180`

## Notes
