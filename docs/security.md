# Rack Proof Security Policy

**Status: provisional.** Where the HTTP RFCs leave dangerous or smuggling-prone inputs to a server's discretion (or permit lenient recovery), Rack Proof defines project-specific security requirements (`SEC-*`). They are reported separately from HTTP and Rack conformance and are mandatory for an overall pass.

## SEC-REQUEST-LINE-SYNTAX

A message whose first line is not a request line, even under the lenient whitespace parsing RFC 9112 permits, must not be delivered to the application.

## SEC-TARGET-CONTROL-OCTET

A request whose request-target contains a control octet (0x00-0x1F or 0x7F) must not be delivered to the application.

## SEC-FIELD-LINE-SYNTAX

A request containing a line in the field section that has no colon, or whose field name is empty or not a token, must not be delivered to the application.

## SEC-INCOMPLETE-HEAD

The application must not be invoked before the complete request head, including its terminating empty line, has been received.

## SEC-FIELD-NAME-UNDERSCORE

A field whose name contains an underscore must not share an environment key with another field. A server rejects the request, drops the field, or, when its key collides with no other field, delivers it.

## SEC-SIZE-LIMITS

Requests within these limits are processed, not refused for their size: a request line of at most 8000 octets, field names of at most 256 octets, field lines of at most 8000 octets, at most 100 field lines totalling at most 16000 octets, and chunk extensions totalling at most 4096 octets per body. Beyond a limit a server may refuse the request with an error status. A request line longer than 1024 octets may also be refused, against the recommendation HTTP-REQUEST-LINE-8000 states.

## SEC-VERSION-MAJOR

A request whose HTTP major version is not 1 must be refused and never delivered to the application.

## SEC-OBS-FOLD

A request containing obsolete line folding (`obs-fold`) in its header or trailer section must be rejected rather than unfolded and delivered to the application.

## SEC-FIELD-VALUE-CONTROL

A request whose field value contains a NUL, bare CR, or other control octet (0x00-0x1F except HTAB, or 0x7F) must be rejected rather than sanitized or delivered to the application.

## SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH

A request carrying both `Transfer-Encoding` and `Content-Length` must be rejected and the connection closed, never delivered to the application.

## SEC-BODY-ERROR-NOT-COMPLETED

When the application's body raises an exception after the response head has been sent, the server must not complete the response: it sends no terminating chunk and nothing further, and closes the connection. A server that has not yet sent the head answers with a 5xx status instead.

A client can then tell that the response failed: content framed by chunks or by a `Content-Length` stops short of its end. Content delimited only by the close of the connection, as in a response to an HTTP/1.0 request, cannot show the failure, and there the start of the content followed by the close is all a server can do. The body is still closed, and `rack.response_finished` callables are still called, with the exception as their error argument.

## SEC-STREAMING-NOT-BUFFERED

Output the application has produced in answer to an HTTP/1.1 request must reach the client without waiting for output the application has yet to produce: each part an Enumerable Body yields, each write to a Streaming Body's stream once the application has flushed it, and each call to `rack.early_hints`.

## SEC-REQUEST-STREAMING-NOT-BUFFERED

A server must deliver an HTTP/1.1 request to the application without waiting for the entire request body to arrive: the application must be able to read body octets as they arrive and to send an early final response before the client finishes sending the body.

## SEC-RESPONSE-LENGTH-MISMATCH

When the content-length the application returns is not the length of the body it returns, the server must not leave the client to misframe what follows on the connection. It answers with a 5xx of its own, corrects the framing and sends the whole body, sends exactly the declared number of octets of a longer body and nothing beyond them, or sends fewer octets than declared and then closes the connection, leaving the response incomplete.

## SEC-RESPONSE-FIELD-INJECTION

A response field the application returns whose name is not a token, or whose value contains CR, LF or NUL, must not reach the client as given. The server answers with a 5xx status, leaves the field out, or replaces the offending octets, and never writes a field line that the application's value smuggled in.

## SEC-RESPONSE-STATUS-INVALID

A status the application returns that is not a three-digit status code of at least 100 must not be written as a status line. The server answers with a 5xx status instead.

## SEC-CLIENT-ABORT-STOPS-BODY

When the client goes away before a response is complete, the server stops consuming the application's body rather than run it to its end for nobody, and still closes the body and runs the `rack.response_finished` callables.

## SEC-CONNECTION-ISOLATION

What a server delivers to the application and writes to a client on one connection is that connection's alone. While other connections are open, no request, environment value, request body or response octet of one connection may reach the application or the client of another.

Rack Proof opens several connections at once, each sending a request that carries a token of its own in its target, a header field and its content, and holds every invocation of the application for a moment so that they overlap. Each connection is judged as it would be alone; a token found in the octets another connection received, or in what the application observed for another connection, is reported under this requirement.

## SEC-FRAMING-AGREEMENT

If accepting interpretations permit connection reuse at different byte offsets, a server that accepts the request must close the connection after its response.

The offset counts the request head and the body as sent on the wire, including any chunk framing and trailers. Rack Proof compares all accepting alternatives that allow another request, including discouraged alternatives. A refusal or a delivery that already ends the connection offers no next offset.

For a single parsed head, Lean proves that every reusable delivery ends at the same offset. When lenient parsing yields several readings, Rack Proof keeps each reading and requires a close only if their reusable offsets disagree. This is a project policy. RFC 9112 §9.3 supplies the rationale for consuming a whole request before reuse.
