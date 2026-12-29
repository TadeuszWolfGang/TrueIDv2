# Maintaining process supervision

Edit `capture.py.in` to change subprocess ownership, pipe handling, cancellation
or cleanup. The target table in `generate.py` specifies the workflow-specific
names and hard ceilings. From a reviewed checkout at the repository root run

```sh
python3 -IB scripts/supervision/generate.py --write
make check-supervisors
make test-supervisors
```

Review and commit the template together with the generated copies. The check
also runs during `make lint` and fails on drift. Generation replaces only the
capture function up to the named next declaration. A renamed or ambiguous
boundary needs review. Code outside that function stays in the owning job.

| Consumer | Function | Seconds | stdout | stderr |
|---|---|---:|---:|---:|
| Native auth | owned_cli_capture | 1800 | 2 MiB | 2 MiB |
| Sycope | owned_cli_capture | 1800 | 2 MiB | 2 MiB |
| Python dependency audit | capture | 1200 | 2 MiB | 2 MiB |
| SDK image scanner | capture | 1200 | 64 MiB | 2 MiB |

Callers may set tighter limits. Each wrapper supplies its own command,
environment and cancellation state. It interprets the exit status, controls
which artifacts are trusted and decides whether another stage may run.
A capture exception sets the wrapper's uncertainty flag. Keep the four
consumers self-contained. They must never import the generator or load a
template from the checkout under evaluation. Regeneration is a development
operation and requires review of changes to any trusted copies or pinned
digests before release.

Use a dedicated single-threaded Linux process with Python 3.11+, pidfds,
subreaper support and readable `/proc/self/task/<pid>/children` for full
coverage. Other platforms run the source checks only. The tests temporarily
damage each copy in a scratch directory, check repairs byte for byte and
exercise just the generated functions with disposable child processes.
They use no credentials, network or live job inputs.
