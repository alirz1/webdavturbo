# WebDAV Turbo

A fast WebDAV server for Synology DSM 7, packaged as a native SPK.

* WebDAV class 1, 2 and 3 (RFC 4918): PROPFIND (including `Depth: infinity`),
  PROPPATCH, MKCOL, COPY, MOVE, DELETE, LOCK/UNLOCK with persistent locks,
  quota properties (RFC 4331).
* Whole tree in one request: streamed `PROPFIND Depth: infinity` and a compact
  NDJSON endpoint, `GET /.dav/tree/{share}/{path}?depth=&fields=&cursor=`,
  with zstd or gzip compression and resumable cursors.
* ownCloud/Nextcloud sync extras: `X-OC-Mtime`, `OC-Checksum` verification,
  `oc:checksums`, `oc:fileid` (works with rclone `vendor=owncloud`).
* Fast uploads: hashing in parallel with writing, temp file plus atomic rename,
  batched durability (one `syncfs` per filesystem at most once a second by default),
  reflink copies on Btrfs.
* DSM accounts (local DSM login API) and optional per-device app passwords.
* Per-share access lists, anonymous read-only shares, per-user/group/share
  speed limits, JSON-lines transfer log, Synology recycle bin.
* HTTP/1.1, HTTP/2 (TLS and h2c) with large flow-control windows for
  high-latency links such as WireGuard.

## Build

    go build -trimpath -ldflags "-s -w -X main.version=0.1.0" ./cmd/webdavturbo

## Run

    webdavturbo check-config -config webdavturbo.yaml
    webdavturbo serve -config webdavturbo.yaml
    webdavturbo hash-password      # bcrypt hash for an app password

See `webdavturbo.example.yaml` for every option.

## Tree endpoint

    GET /.dav/tree/webdav/photos?depth=-1&fields=path,type,size,mtime,etag,sha1
    Accept-Encoding: zstd

Returns one JSON object per line: a header, one line per entry
(`{"p":"a/b.jpg","t":"f","s":1234,"m":1700000000,...}`), and a final
`{"end":true,"count":N}` line, or a `cursor` to resume a truncated listing.

## Licence

MIT, see LICENSE.
