---
title: The native protocol
description: A Go client over a binary frame protocol, and when it is worth using instead of S3.
---

The native protocol is a binary alternative to the S3 API, on the same server
and the same storage. It exists because HTTP + XML + SigV4 is a lot of ceremony
for a service talking to its own object store — SigV4 in particular re-hashes
the whole request body on every call.

The wire format is documented in
[Native protocol reference](/jay/reference/native-protocol/). This page is about
using it.

## Connecting

```go
import "github.com/ivangsm/jay/proto/client"

c, err := client.Dial(ctx, "localhost:4444", tokenID, secret,
    client.WithPoolSize(4))
if err != nil {
    log.Fatal(err)
}
defer c.Close()
```

`Dial` opens a pool, not a connection. Sizing it to your expected concurrency is
the single most important thing you can do for throughput — a request that finds
no idle connection pays for a TCP handshake and an auth handshake before it
sends a byte.

The options are functional: `WithPoolSize`, `WithTLS`, `WithLogger`,
`WithTimeouts` and `WithS3Endpoint` (for `PresignURL`, below). Their zero
values are the defaults the server's own limits are sized against.

Only reads can be retried automatically on stale pooled connections. A lost
mutation response can mean the operation already completed. Check
`errors.Is(err, client.ErrIndeterminate)` and reconcile the object or upload
before trying again. Repeating a delete can remove a replacement object.

## Every operation takes a context

Its deadline caps the per-operation deadline the client derives from the
transfer size, and cancelling it aborts the operation in flight. The error you
get back is the context's own (`errors.Is(err, context.Canceled)`), not the
socket's "i/o timeout".

Cancellation costs the connection it interrupted: the protocol has no cancel
frame, so a frame abandoned halfway leaves the stream unaligned and the client
closes it rather than pool it. A `GetObject` body keeps watching its context
until you `Close` it.

## Operations

```go
ctx := context.Background()

// Buckets
_, err = c.CreateBucket(ctx, "mybucket")

// Upload
result, err := c.PutObject(ctx, "mybucket", "hello.txt",
    strings.NewReader("hello world"), 11, nil)

// Download
obj, err := c.GetObject(ctx, "mybucket", "hello.txt")
data, _ := io.ReadAll(obj.Body)
obj.Body.Close()

// A slice of an object — offset 1024, 4096 bytes. Size is the whole object's,
// ContentLength what the body yields; length <= 0 reads to the end.
part, err := c.GetObjectRange(ctx, "mybucket", "large.bin", 1024, 4096)

// Server-side copy: the bytes never cross the wire.
_, err = c.CopyObject(ctx, "mybucket", "hello.txt", "archive", "hello-2026.txt")

// Multipart
uploadID, _ := c.CreateMultipartUpload(ctx, "mybucket", "large.bin", nil)
etag1, _ := c.UploadPart(ctx, "mybucket", "large.bin", uploadID, 1, part1Reader, part1Size)
etag2, _ := c.UploadPart(ctx, "mybucket", "large.bin", uploadID, 2, part2Reader, part2Size)
c.CompleteMultipartUpload(ctx, "mybucket", "large.bin", uploadID, []client.CompletePart{
    {PartNumber: 1, ETag: etag1},
    {PartNumber: 2, ETag: etag2},
})

// Listing
list, _ := c.ListObjects(ctx, "mybucket", &client.ListOptions{Prefix: "photos/"})
```

`GetObjectRange` and `CopyObject` are newer than the rest. A jay that predates
them answers with the code `UnknownOp` and keeps the connection; `client.IsUnknownOp`
recognises it so you can fall back to `GetObject` and a seek, or to a
`GetObject` + `PutObject` pair.

## Presigned URLs, without a round trip

A presigned URL is what you hand to something that is not your Go program — a
browser, a `curl`, another service — so it can fetch or upload one object over
the S3 API for a while without holding your token.

```go
c, err := client.Dial(ctx, "jay:4444", tokenID, secret,
    client.WithS3Endpoint("https://s3.example.com"))

url, err := c.PresignURL("GET", "photos", "2026/cat.jpg", 15*time.Minute)
```

The signature is SigV4 in its query-string form, the one `aws s3 presign`,
boto3 and minio-go produce and consume — and it is an HMAC over the token
secret the client already holds. That is why there is no opcode for it: the
client computes it locally, exactly as the AWS SDKs do, and never asks the
server anything.

`WithS3Endpoint` is required for this one method and nothing else. The
signature covers the host, so the URL has to be signed against the address it
will be fetched from, and the native address is not that.

## When to reach for it

Use the native protocol when:

- **Your client is Go** and lives on the same trusted network as Jay.
- **You upload bodies larger than 32 MiB in one request.** SigV4 buffers the
  body to recompute its hash, so the S3 path caps signed payloads at 32 MiB;
  larger uploads have to go unsigned or multipart. The native protocol has no
  such limit.
- **Request rate matters more than portability.** The protocol carries no XML,
  no header parsing and no per-request signature.

Use the S3 API when the caller is not Go, when the network is not trusted, or
when you want a tool you did not write to work against Jay.

## Security boundary

**Without TLS the handshake sends `token_id:secret` as plain bytes.** On a
container network or a private subnet that is fine, and it is the default. Over
anything else it publishes the credential to whatever is on the path.

Turn on TLS by giving the native listener its own key pair:

```bash
JAY_NATIVE_TLS_CERT=/etc/jay/native-fullchain.pem
JAY_NATIVE_TLS_KEY=/etc/jay/native-privkey.pem
```

Then dial with a TLS config:

```go
c, err := client.Dial(ctx, addr, tokenID, secret,
    client.WithPoolSize(4),
    client.WithTLS(&tls.Config{MinVersion: tls.VersionTLS12}))
```

Three things about that pair are deliberate:

- **It is separate from `JAY_TLS_CERT`.** Enabling TLS on the S3 port does not
  enable it here. Inheriting that certificate would mean an unrelated setting
  silently changed this transport and broke every client already connected to
  it in the clear.
- **Setting one without the other aborts startup.** It does not warn and serve
  in the clear — that combination would publish every client's credential while
  looking like a working server.
- **There is no negotiation.** A TLS client fails against a plaintext listener
  and a plaintext client fails against a TLS one. A transport that fell back on
  its own would make the encryption unverifiable from the client side.

TLS costs the `sendfile(2)` fast path on downloads, since encryption has to see
every byte. That is the reason it is opt-in rather than the default.

If you do not use the native protocol at all, turn the listener off entirely
with an empty `JAY_NATIVE_ADDR`.

## Limits and timeouts

The server holds up to 1000 concurrent connections by default
(`JAY_NATIVE_MAX_CONNS`). The one past the cap is refused during the handshake, and `Dial` — or the operation that
needed a new connection — returns `client.ErrServerBusy`: the server is up and
full, so back off and retry rather than fail over. Handshakes must complete
within 10 seconds and an idle connection is dropped after 60.

Read and write deadlines are **scaled to the size of the transfer** rather than
fixed: a floor of 30 seconds plus an allowance of 1 MB/s. A slow client cannot
pin a goroutine or hold a connection slot forever, and a large legitimate
transfer is not cut off halfway.

Rate limiting on this transport is **per token, not per connection**. Opening
more connections with the same token does not buy more budget.

A rate-limited request comes back as a `*client.Error` with code
`RateLimitExceeded`, which is the one retryable `BadRequest`. For an upload
larger than 10 MiB the server answers without reading the body and closes the
connection; the client still reports the code, not the broken pipe, and does
not return that connection to the pool. The same holds for any refused upload
with more than 10 MiB left unread. After a rate-limited upload larger than
1 MiB the client also drops the connection, although today's server keeps it:
the server's threshold is meant to come down to 1 MiB, and the client already
plans for it at the price of one reconnect. The details are in
[the reference](/jay/reference/native-protocol/#refusing-a-frame-without-reading-it).

`JAY_NATIVE_TOKEN_BYTES_PER_SEC` caps the object bytes a token moves per
second, uploads and downloads together; it is off by default. It never refuses
anything — transfers just take longer — but the client's own deadlines assume
1 MiB/s per transfer (`Timeouts.BytesPerSec`). With a cap below 1 MiB/s times
the transfers a token runs at once, lower that option to match, or large
transfers time out on the client side.
