# Benchmarks

Our crates against the ones most used for the same work, on one machine with one
command each. Why these: [D24 and D25](DECISIONS.md).

**Measured:** 2026-12-30 · commit `a989f0d` · Intel Core i7-8700K @ 3.70 GHz, 12 threads ·
Linux 6.12 · rustc 1.100.1, release build

| Compared with | Version | For |
| --- | --- | --- |
| `reqwest` | 0.13.6, on `hyper` 1.13.1 and `rustls` | The client |
| `hyper` | 1.13.1, with `hyper-util` 0.1.23 | The server |
| `tokio-tungstenite` | 0.30.0 | WebSocket broadcast |

`bench/Cargo.lock` pins them all.

## Reproduce

Only this repository is needed, with [tsr](https://tsr.opentechf.org) and Python 3, on
Linux:

```sh
tsr bench:client         # also needs node and openssl
tsr bench:server         # also needs oha: cargo install oha
tsr bench:ws-broadcast   # runs only when the load average is under 1
```

Each prints its table, the versions and the load. Each script says at its top what it
runs and how it counts. Use an idle machine, and compare the **ratios**: times are this
machine's.

## How to read them

- **Ratio** is ours ÷ theirs, the median over the rounds. The two take turns in a
  random order, seconds apart. For time and CPU, **under 1 is better for us**; for
  requests per second, over 1 is.
- **CPU** is the process's user and system time per request. It says more than the wall
  time, where the other end is often what is waited for.
- **Middle half** is where the middle half of the rounds' CPU ratios lie. A range that
  holds 1.00 is no difference.
- Everything runs over loopback, so no network's delay is in here.
- **Load:** each of the three started at a load average under 1.

## Client against reqwest

The same requests to the same server, Node's own; 15 rounds.

| Workload | Wall ms: reqwest | otf-http | Ratio | CPU µs/request: reqwest | otf-http | Ratio | Middle half |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **HTTP/1.1** small GET | 227 | 172 | 0.72 | 41.9 | 20.2 | **0.44** | 0.42–0.48 |
| 100 at a time | 556 | 451 | 0.79 | 40.5 | 16.1 | **0.43** | 0.42–0.44 |
| 1 MiB of text in gzip | 452 | 280 | 0.62 | 2988.6 | 2014.9 | **0.69** | 0.67–0.70 |
| 4 MiB streamed upload | 421 | 281 | 0.69 | 2004.2 | 1145.8 | **0.57** | 0.56–0.57 |
| **HTTP/2** small GET | 594 | 501 | 0.83 | 92.6 | 82.1 | **0.90** | 0.87–0.92 |
| 100 at a time | 671 | 555 | 0.82 | 30.5 | 15.1 | **0.50** | 0.48–0.50 |
| 1 MiB of text in gzip | 492 | 305 | 0.63 | 3343.9 | 2446.1 | **0.73** | 0.73–0.74 |
| 4 MiB streamed upload | 1314 | 1230 | 0.95 | 5465.5 | 3859.6 | **0.72** | 0.71–0.73 |

Ours takes less CPU in every row. `reqwest` does more for its caller, which is part of
the difference: it carries a URL, and layers for redirects and decompression, on every
request. HTTP/1.1 is in the clear and HTTP/2 over TLS, so the two are not to be compared
with each other.

## Server against hyper

One thread for each server, on a core of its own; the load comes from `oha`; 8 rounds, in
the clear.

| Workload | Requests/s: hyper | otf-http | Ratio | CPU µs/request: hyper | otf-http | Ratio | Middle half |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **HTTP/1.1** small GET, 1 connection | 32857 | 31761 | 0.95 | 14.4 | 15.0 | 1.08 | 1.02–1.09 |
| 100 connections | 92459 | 80272 | 0.92 | 10.7 | 11.8 | 1.15 | 1.00–1.26 |
| 1 MiB streamed download | 4608 | 3834 | 0.83 | 216.7 | 260.0 | 1.18 | 1.15–1.26 |
| 1 MiB upload | 7971 | 5513 | 0.69 | 126.7 | 183.3 | 1.49 | 1.43–1.52 |
| **HTTP/2** small GET, 1 connection | 23247 | 25833 | 1.11 | 21.2 | 17.5 | **0.83** | 0.78–0.92 |
| 100 connections | 55883 | 61929 | 1.10 | 17.7 | 16.1 | **0.92** | 0.90–0.93 |
| 1 connection, 50 streams | 116432 | 217448 | 1.85 | 3.5 | 3.1 | **0.86** | 0.86–0.93 |
| 1 MiB streamed download | 1874 | 3404 | 1.83 | 530.0 | 293.3 | **0.55** | 0.51–0.59 |
| 1 MiB upload | 3229 | 2427 | 0.76 | 306.7 | 413.3 | 1.33 | 1.17–1.40 |

- **Ahead:** HTTP/2, except uploads.
- **Behind:** uploads over both protocols, and large HTTP/1.1 downloads: `hyper` moves
  bodies with less work than we do there. Small HTTP/1.1 requests on one connection are
  slightly behind.
- **Unclear:** HTTP/1.1 with 100 connections. The range reaches 1.00, and rounds differed
  widely.

## WebSocket broadcast

One 16 KiB message to 1,000 connections, on one thread; medians of 7 runs.

| | Time | CPU | Peak memory over idle | Kept |
| --- | --- | --- | --- | --- |
| otf-http, shared | 10.65 ms | 11.09 ms | 17.23 MiB | 17.14 MiB |
| otf-http, a copy for each | 13.11 ms | 15.15 ms | 32.99 MiB | 32.05 MiB |
| `tokio-tungstenite` | 9.03 ms | 9.55 ms | 17.43 MiB | 17.43 MiB |

Sharing the message halves the memory. `tokio-tungstenite` shares it too: it holds as
much memory as we do, and takes about 15% less time.
