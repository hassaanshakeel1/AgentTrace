# Contributing

1. Set up the project with `setup.ps1`.
2. Make a small change with a test.
3. Run the checks in the folder `tool`:

   ```powershell
   .\scripts\run_all_checks.ps1
   ```

## Rules for evidence and numbers

- Never add real evidence, personal data, keys, disk images or RAM images. Use small synthetic data.
- Evidence is opened for reading only and is never executed.
- Do not tune detection rules on `tests/corpus/holdout` or on public data sets. Use `tests/corpus/dev`, raise the version of the rule and record the effect in `docs/IMPROVEMENTS.md`.
- Every number in the documentation must come from a real run.
