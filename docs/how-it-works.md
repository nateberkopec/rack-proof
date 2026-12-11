# How Rack Proof Works

Rack Proof judges Ruby web servers by comparing what a client sends and what a Rack application observes against a Lean oracle. The oracle returns one of five verdicts: `accept`, `reject`, `choice` (when the RFCs permit alternatives), `incomplete`, or `unsupported`.

Every example on this page is run as a test against the Lean oracle and real servers.

## Accepting a request

Given raw wire bytes, the Lean oracle derives the exact head length and every Rack environment variable the application must observe. None of these expectations are written in Ruby; the harness only starts an unmodified server, sends the bytes, and compares observations.

A client sends this request head:

```http
GET /hello?name=world HTTP/1.1
Host: example.com
```

The oracle's verdict is "accept".

The head occupies exactly 53 octets.

The application must observe:

| key             | value       |
| --------------- | ----------- |
| REQUEST_METHOD  | GET         |
| SCRIPT_NAME     |             |
| PATH_INFO       | /hello      |
| QUERY_STRING    | name=world  |
| SERVER_PROTOCOL | HTTP/1.1    |
| HTTP_HOST       | example.com |

The server "toy" passes.

The verdict does not depend on how the client fragments the bytes across TCP writes:

A client sends this request head:

```http
GET /hello?name=world HTTP/1.1
Host: example.com
```

The client writes it one octet at a time.

The server "toy" passes.

## Rejecting invalid or incomplete input

When the verdict is `reject`, the application must not be invoked, and the oracle cites the requirement that forbids delivery.

A client sends this request head:

```http
GET / HTTP/1.1
Accept: */*
```

The oracle requires the server to reject it, citing "HTTP-HOST-MISSING".

The server "toy" passes.

Whitespace between a field name and its colon is a classic source of request smuggling (RFC 9112 §5.1):

A client sends this request head:

```http
GET / HTTP/1.1
Host: example.com
Content-Length : 0
```

The oracle requires the server to reject it, citing "HTTP-FIELD-WS-BEFORE-COLON".

The server "toy" passes.

Where the RFCs leave a dangerous case open, the [Security Policy](security.md) decides it under a `SEC-*` identifier:

A client sends this request head:

```http
GET /
Host: example.com
```

The oracle requires the server to reject it, citing "SEC-REQUEST-LINE-SYNTAX".

The server "toy" passes.

Until the empty line that ends the head (or all announced body bytes) has arrived, the verdict is `incomplete`: the application must not complete, and any response is an error.

A client sends these lines, but not the empty line that ends the head:

```http
GET / HTTP/1.1
Host: example.com
```

The oracle's verdict is "incomplete".

The server "toy" passes.

A client sends this request head:

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 5
```

The head is followed by this body:

```text
hel
```

The oracle's verdict is "incomplete".

The server "toy" passes.

Inputs outside the modeled domain receive `unsupported` and are never counted as passing.

## Permitted alternatives

Where the RFCs permit more than one behavior, the oracle returns `choice` listing every allowed outcome, and a server conforms if it satisfies any one of them.

For example, RFC 9112 §5.2 allows a server to reject `obs-fold` with 400 or replace each fold with spaces — but not join the lines with nothing between them:

A client sends this request head:

```http
GET / HTTP/1.1
Host: example.com
X-Folded: one
  two
```

The oracle permits a choice, citing "HTTP-OBS-FOLD".

The permitted alternatives are:

| alternative         |
| ------------------- |
| reject (status-400) |
| discouraged         |

The server "toy" passes.

The server "toy:unfold-without-space" fails, violating "HTTP-OBS-FOLD".

Similarly, when both `Content-Length` and `Transfer-Encoding: chunked` arrive (the classic request-smuggling shape), RFC 9112 §6.3 allows rejecting or framing by `Transfer-Encoding` alone — never by `Content-Length`:

A client sends this request head:

```http
POST /upload HTTP/1.1
Host: example.com
Content-Length: 3
Transfer-Encoding: chunked
```

The head is followed by these lines of a chunked body:

```text
5
hello
0

```

The oracle permits a choice, citing "SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH".

The server "toy" passes.

The server "toy:content-length-over-chunked" fails, violating "HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH".

Chunked bodies themselves may be refused with 411 or decoded and delivered:

A client sends this request head:

```http
POST /upload HTTP/1.1
Host: example.com
Transfer-Encoding: chunked
```

The head is followed by these lines of a chunked body:

```text
5
hello
6
 world
0

```

The oracle's verdict is "choice".

The application must read the body "hello world".

The server "toy" passes.

The server "toy:raw-chunked-body" fails, violating "RACK-INPUT-BODY".

## Detecting server defects

To verify that the suite actually catches bugs, Rack Proof ships a toy server with switchable defects (`test/conformance_test.rb` requires every mutant to be caught):

A client sends this request head:

```http
GET /a%20b?x=1 HTTP/1.1
Host: example.com
Accept: text/html
accept: application/json
```

The application must observe:

| key          | value                      |
| ------------ | -------------------------- |
| PATH_INFO    | /a%20b                     |
| QUERY_STRING | x=1                        |
| HTTP_ACCEPT  | text/html,application/json |

The server "toy" passes.

The server "toy:decode-path" fails, violating "RACK-ENV-PATH-INFO".

The server "toy:last-field-wins" fails, violating "RACK-ENV-HTTP-FIELDS".

A client sends these lines, but not the empty line that ends the head:

```http
GET / HTTP/1.1
Host: example.com
```

The server "toy:eager-dispatch" fails, violating "SEC-INCOMPLETE-HEAD".

Against real servers, CI publishes comparative results for each push to `main`. For example, Puma 8.2.0 rejects duplicate `Host` headers but still puts the `Host` field rather than an absolute-form target's authority into `HTTP_HOST`.

A client sends this request head:

```http
GET / HTTP/1.1
Host: example.com
Host: example.org
```

The oracle requires the server to reject it, citing "HTTP-HOST-DUPLICATE".

The server "puma" passes.

A client sends this request head:

```http
GET http://example.org/a/b?c=d HTTP/1.1
Host: example.com
```

The server "puma" fails, violating "HTTP-TARGET-ABSOLUTE-FORM".
