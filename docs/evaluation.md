# Evaluation for v0.1.0

## Labeled regression corpus

53 synthetic source snippets cover positive signals and benign near-matches. Expected labels are committed in [tests/corpus.py](../tests/corpus.py). The engine matched the full expected rule set on all 53 snippets, with 28 expected rule hits, zero unexpected hits, and zero missed hits. This corpus was developed alongside the rules. Its results describe regression coverage, and do not estimate accuracy on unseen skills.

Separately, the test suite exercises archive paths, ZIP and TAR parsing, expansion limits, symlinks, output encoding, exposure of source text in reports, report writing, and harness selection.

## Throughput

| Environment | Files | Inspected | Median scan time | Throughput |
| --- | ---: | ---: | ---: | ---: |
| macOS, Intel Core i7-10750H, CPython 3.9.6 | 1,000 | 3.69 MiB | 0.382 s | 2,615 files/s · 9.66 MiB/s |

This is one warmed local-disk run. The benchmark reports the median of five measured passes after one warm-up. It includes reads, decoding, matching, and finding collection. Archive decoding, process startup, and report rendering are outside this timing. The generated set contains mostly ordinary Markdown with a labeled signal in every twentieth file.

```sh
python tests/benchmark.py
```

## Public bundle smoke test

We scanned a ZIP of the [Anthropic skills repository at commit c82f95b](https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0) using CPython 3.12.15. The scanner inspected 413 text files (6.84 MiB) in 1.294 seconds. It returned one review finding for a dynamic Python shell invocation. Coverage recorded 54 media exclusions, one unsupported binary or encoding, and one nested archive. This run verifies real archive handling. The bundle has no exhaustive ground-truth labels, so this run cannot measure precision or recall.
