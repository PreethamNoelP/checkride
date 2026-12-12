# Adversarial corpus

Cases written to break checkride's human-oversight rule, run with:

```console
$ python benchmarks/run.py --corpus benchmarks/adversarial
```

Each unit isolates one property: its inputs are validated and its sinks
are handled, so the only labelled issue is whether a human approved the
action. Safe units (`safe_*`) mark their sinks `expect-clean`, so the run
reports a false-positive rate. `known-miss` marks what checkride gets wrong
today; a fix flips it to `expect` in the same commit.

This corpus was built to find weaknesses. Its numbers say where the rule
fails, not how often those patterns occur in real servers.
