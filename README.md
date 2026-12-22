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

## Install

1. Check the table below and download the SPK for your model from the
   [latest release](https://github.com/alirz1/webdavturbo/releases/latest).
   The file name is `webdavturbo_<arch>-7.2_<version>-<rev>.spk`. Compare its
   SHA256 with `SHA256SUMS.txt` from the same release.
2. In DSM open **Package Center**, click **Manual Install** (top right),
   choose the SPK and follow the wizard (pick the shared folder to serve).
3. Open **WebDAV Turbo** from the DSM main menu to set ports, users and shares.

Not sure which architecture your model has? On DSM, **Control Panel > Info
Center** shows the CPU. Most Plus-series and newer models are x64; many
Value-series and some J-series models are aarch64.

| Architecture | SPK file         | DSM       | Status                              |
|--------------|------------------|-----------|-------------------------------------|
| x64          | `x64-7.2`        | 7.2+      | Supported. DSM 7.4 tested on x64.   |
| aarch64      | `aarch64-7.2`    | 7.2+      | Supported, built but untested.      |
| 32-bit (armv7, armv5, ppc) | n/a | any    | Not supported.                      |
| any          | n/a              | below 7.2 | Not supported.                      |

DSM 7.4 has been tested on x64 only; other models are untested.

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

## Releases

Pushing a tag like `v0.2.7` runs `.github/workflows/release.yml`, which builds
the x64-7.2 and aarch64-7.2 SPKs with [spksrc](https://github.com/SynoCommunity/spksrc)
and attaches them and `SHA256SUMS.txt` to the GitHub release for that tag.
The workflow needs no secrets. It builds from the spksrc commit pinned in
`SPKSRC_REF` in the workflow file.

## Licence

MIT, see LICENSE.
