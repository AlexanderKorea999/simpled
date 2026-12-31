# staticd

A small Linux static-file server written in C. It uses `epoll` for concurrent
connections and `sendfile(2)` to transfer file data without copying it through
userspace. Files that fit are cached in memory on first request (up to 256 MiB
by default) and served directly from RAM. The least-recently-used entries are
evicted to stay within the cache limit; files that do not fit are sent with
`sendfile(2)`. `inotify` invalidates cached files when content or directory
entries change, so cache hits do not need to reopen or stat the file.

## Build and run

```sh
make
./staticd [directory] [port]
```

The defaults are the current directory and port `8080`. For example:

```sh
./staticd ./public 8080
```

It serves `GET` and `HEAD`, maps directories to `index.html`, and closes each
connection after one response. Symlinks are not followed. Directory listings
and HTTPS are not supported.
