# pqc-diff

**Stop quantum-vulnerable crypto from creeping back in.**

Full repository scanners find every RSA and ECC call you already have. That is a migration backlog, not a merge gate. `pqc-diff` looks only at the lines a pull request **adds**, so a team that has started moving to post-quantum crypto can block regressions today without fixing the whole codebase first.

```bash
pip install git+https://github.com/devsoniclk/pqc-diff
pqc-diff --base origin/main          # in CI
pqc-diff --staged                    # as a pre-commit hook
git diff | pqc-diff --diff-file -
```

GitHub Actions, with inline annotations:

```yaml
- uses: actions/checkout@v4
  with: { fetch-depth: 0 }
- run: pip install git+https://github.com/devsoniclk/pqc-diff
- run: pqc-diff --base origin/${{ github.base_ref }} --format github
```

Flags RSA, ECDSA/ECC, Ed25519/X25519, DH/DSA, classical key material and JWT/TLS settings (PQD001 to PQD006) across Python, JS/TS, Go, Java and configs. Hybrid groups such as `X25519MLKEM768` are not flagged. Symmetric crypto and hashes are out of scope because Grover only halves their strength. Allow a deliberate exception by adding `pqc-ok: reason` on the line. MIT licensed, no dependencies.
