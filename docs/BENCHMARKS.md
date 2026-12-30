# Benchmarks

Our crates against the ones most used for the same work, on one machine with one
command each. Why these: [D24 and D25](DECISIONS.md).

**Measured:** 2026-12-30 · commit `ccd8f48` · Intel Core i7-8700K @ 3.70 GHz, 12 threads ·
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

> [!NOTE]
> The client and server were measured while other programs used the disk (load average
> about 12). The processor was mostly free, and a short earlier run gave the same
> picture, but an idle machine would give cleaner numbers.

## Client against reqwest

The same requests to the same server, Node's own; 15 rounds.

| Workload | Wall ms: reqwest | otf-http | Ratio | CPU µs/request: reqwest | otf-http | Ratio | Middle half |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **HTTP/1.1** small GET | 268 | 194 | 0.72 | 48.9 | 23.5 | **0.48** | 0.45–0.49 |
| 100 at a time | 607 | 511 | 0.95 | 42.6 | 18.3 | **0.49** | 0.44–0.53 |
| 1 MiB of text in gzip | 475 | 280 | 0.57 | 3130.6 | 2018.2 | **0.61** | 0.57–0.63 |
| 4 MiB streamed upload | 445 | 303 | 0.73 | 2097.4 | 1175.8 | **0.59** | 0.56–0.62 |
| **HTTP/2** small GET | 668 | 559 | 0.87 | 101.9 | 90.8 | **0.90** | 0.86–0.94 |
| 100 at a time | 709 | 619 | 0.90 | 27.2 | 16.2 | **0.53** | 0.51–0.60 |
| 1 MiB of text in gzip | 565 | 316 | 0.57 | 3791.9 | 2540.4 | **0.66** | 0.63–0.69 |
| 4 MiB streamed upload | 1435 | 1372 | 0.93 | 5981.2 | 4291.5 | **0.71** | 0.68–0.73 |

Ours takes less CPU in every row. `reqwest` does more for its caller, which is part of
the difference: it carries a URL, and layers for redirects and decompression, on every
request. HTTP/1.1 is in the clear and HTTP/2 over TLS, so the two are not to be compared
with each other.

## Server against hyper

One thread for each server, on a core of its own; the load comes from `oha`; 8 rounds, in
the clear.

| Workload | Requests/s: hyper | otf-http | Ratio | CPU µs/request: hyper | otf-http | Ratio | Middle half |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **HTTP/1.1** small GET, 1 connection | 19711 | 19052 | 0.95 | 21.9 | 24.4 | 1.11 | 1.07–1.18 |
| 100 connections | 67637 | 73815 | 1.09 | 13.6 | 12.7 | **0.94** | 0.93–0.97 |
| 1 MiB streamed download | 3552 | 2677 | 0.78 | 280.0 | 360.0 | 1.26 | 1.22–1.33 |
| 1 MiB upload | 6952 | 4181 | 0.61 | 136.7 | 236.7 | 1.73 | 1.56–1.83 |
| **HTTP/2** small GET, 1 connection | 13121 | 14778 | 1.08 | 32.5 | 28.8 | **0.89** | 0.86–0.95 |
| 100 connections | 49274 | 57311 | 1.19 | 19.4 | 17.0 | **0.86** | 0.83–0.87 |
| 1 connection, 50 streams | 74242 | 129361 | 1.82 | 5.8 | 5.5 | 0.96 | 0.91–1.00 |
| 1 MiB streamed download | 1201 | 2313 | 1.88 | 810.0 | 423.3 | **0.52** | 0.51–0.53 |
| 1 MiB upload | 2511 | 1954 | 0.78 | 376.7 | 496.7 | 1.31 | 1.25–1.37 |

- **Ahead:** many connections, and HTTP/2 except uploads.
- **Behind:** uploads over both protocols, and large HTTP/1.1 downloads. `hyper` moves
  bodies over HTTP/1.1 with less work than we do.

## WebSocket broadcast

One 16 KiB message to 1,000 connections, on one thread; medians of 7 runs. Measured at
commit `30beddd`, on an idle machine (load 0.96).

| | Time | CPU | Peak memory over idle | Kept |
| --- | --- | --- | --- | --- |
| otf-http, shared | 12.99 ms | 12.37 ms | 17.36 MiB | 17.15 MiB |
| otf-http, a copy for each | 15.33 ms | 16.48 ms | 33.07 MiB | 32.07 MiB |
| `tokio-tungstenite` | not yet measured on an idle machine | | | |
