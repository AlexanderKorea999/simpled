# staticd

A small Linux static-file server written in C. It uses `epoll` for concurrent
connections and `sendfile(2)` to transfer file data without copying it through
userspace.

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
