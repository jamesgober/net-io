# The forwarder bench (G-11)

Forwarders built on net-io's reactor, against nginx doing the same work, on one Linux machine. A gain in net-io, http-net, proxy-net, or serve-net counts when this bench shows it.

## What runs

Every target forwards kept-alive `GET`s to the same nginx origin (`origin.conf`, 2 workers, on `127.0.0.1:9000`) and meets the same closed-loop load from `wrk`. Targets, connection counts, and repeats are interleaved, so each repeat sees every target under the same conditions.

With `G11_SET=sum` (the default on CI):

| target | what it is |
|---|---|
| `nginx` | nginx, 4 workers, setting the six request fields proxy-net's rewrite writes (`nginx-sum.conf`) |
| `own` | the forwarder with no HTTP work: upstream connections adopted onto the client's worker (`AdoptSpec::worker`), client and upstream joined by posts |
| `sum` | `own` plus what a real forwarder does: http-net parsing both sides with serve-net's default limits, proxy-net's route, pick, and request and response rewrites, the answer in the framing it came in |
| `lean` | `sum` with no allocation per request; see the top of `src/sum.rs` for what it changes |
| `*-chunked` | the same, with the origin's answer chunked |
| `*-16k`, `*-64k` | nginx, `own`, `sum`, and `lean` with a 16 KiB or 64 KiB answer: where a body copy shows. The forwarders hold up to 256 KiB of output per connection (`Limits::output_budget`), and nginx gets 256 KiB of proxy buffers, so neither writes to disk |

After the rows: allocations per request (perf uprobes on libc's `malloc`, `calloc`, and `realloc`), and a profile of `sum` and `lean` by function.

With `G11_SET=plain`: `cross` (upstreams on the least-loaded worker), `own`, `reuseport` (4 processes of 1 worker), and `serve-net` answering a fixed page by itself, against nginx with `nginx.conf`.

`g11-bench layers 127.0.0.1:9000` times each layer alone, on canned bytes, in one thread.

Each row gives requests per second, the percentage of nginx in the same repeat, p50 and p99, and context switches and system calls per request of the target's own processes.

## On CI

Actions, "G-11 bench", Run workflow: choose the set and the number of repeats (0 runs only the allocation count and the profile). The results are in the job summary and in the `g11-bench` artifact. A push to a `perf/g11*` branch runs it too.

## On a Linux machine

Needs `nginx`, `wrk`, `curl`, and for the counts `perf` (with `kernel.perf_event_paranoid=-1`) and `strace`, with `sudo` for `perf` and `strace`.

```text
cargo build --release --manifest-path bench/g11/Cargo.toml
G11_SET=sum bash bench/g11/run.sh 10 3 16 64 256
```

The first three arguments are the seconds per row, the repeats, and the connection counts. `wrk`, the targets, and the origin share the machine, so read the numbers against nginx's in the same repeat, not as absolutes.

## Measuring a change

1. Run the bench on `main` and on the change, in the same way (same set, same repeats).
2. Compare each target's percentage of nginx, not its requests per second: runners differ by a factor of two or more between runs.
3. A change in http-net, proxy-net, or serve-net is measured by pointing `Cargo.toml` here at a version that has it (published, or a `[patch.crates-io]` entry while it is in review; never committed as a path to another repository).
