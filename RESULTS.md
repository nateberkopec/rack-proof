# Conformance results

Results of Rack Proof 1.0.0 for the servers it currently targets.
CI publishes these results for every push to main, as the `results` artifact
and GitHub Pages site of the "Conformance results" workflow;
`rake report results` writes `tmp/site/` locally.

| Server | Version | Requirements | HTTP | Rack | Security policy | Scenarios | Unsupported |
| --- | --- | ---: | --- | --- | --- | ---: | ---: |
| puma | 8.2.0 | 112 / 161 (70%) | **fail** (59/88) | **fail** (40/54) | **fail** (13/19) | 1500 | 4 |
| falcon | 0.57.0 | 101 / 161 (63%) | **fail** (53/88) | **fail** (36/54) | **fail** (12/19) | 1500 | 4 |
| pitchfork | 0.19.1 | 109 / 161 (68%) | **fail** (54/88) | **fail** (43/54) | **fail** (12/19) | 1500 | 4 |
| raptor | 0.29.4 | 158 / 161 (98%) | **fail** (87/88) | pass (54/54) | **fail** (17/19) | 1500 | 4 |
| node | 26.15.1 (llhttp 9.5.0) | 80 / 107 (75%) | **fail** (65/88) | n/a | **fail** (15/19) | 1500 | 135 |
| go | 1.27.5 | 80 / 107 (75%) | **fail** (68/88) | n/a | **fail** (12/19) | 1500 | 135 |
| hyper | 1.13.1 (httparse 1.10.1) | 77 / 107 (72%) | **fail** (62/88) | n/a | **fail** (15/19) | 1500 | 135 |
| nginx | 1.31.11 | 72 / 107 (67%) | **fail** (60/88) | n/a | **fail** (12/19) | 1500 | 135 |
| verilith | 0.1.0 (verilith-http 0.1.0) | 91 / 107 (85%) | **fail** (74/88) | n/a | **fail** (17/19) | 1500 | 135 |

## Requirements violated

| Requirement | Category | puma | falcon | pitchfork | raptor | node | go | hyper | nginx | verilith |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`HTTP-1.0-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#93-persistence) | HTTP | 0 | 1 | 10 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-1.0-FULL-MESSAGE-FORMAT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#41-message-types) | HTTP | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#72-entity-body) | HTTP | 0 | 0 | 11 | 0 | 23 | 0 | 0 | 0 | 0 |
| [`HTTP-AUTHORITY-FORM-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#323-authority-form) | HTTP | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-BODY-INCOMPLETE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNK-EXT-IGNORED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#711-chunk-extensions) | HTTP | 0 | 10 | 9 | 0 | 1 | 1 | 0 | 10 | 0 |
| [`HTTP-CHUNK-SIZE-OVERFLOW`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#71-chunked-transfer-coding) | HTTP | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNKED-MALFORMED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#71-chunked-transfer-coding) | HTTP | 1 | 43 | 11 | 0 | 2 | 37 | 37 | 35 | 0 |
| [`HTTP-CLOSE-AFTER-CLOSE-SENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#96-tear-down) | HTTP | 3 | 3 | 100 | 0 | 18 | 4 | 1 | 2 | 3 |
| [`HTTP-CONNECT-REJECT-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9931.md#8-requirements-for-http-connect) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 24 |
| [`HTTP-CONNECT-RESPONSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#936-connect) | HTTP | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 32 |
| [`HTTP-CONNECTION-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#96-tear-down) | HTTP | 2 | 11 | 1 | 0 | 1 | 0 | 1 | 1 | 0 |
| [`HTTP-CONTENT-LENGTH-REPEATED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#86-content-length) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| [`HTTP-DATE-ORIGIN`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#661-date) | HTTP | 1 | 1257 | 373 | 0 | 454 | 246 | 1 | 1 | 0 |
| [`HTTP-EXPECT-CONTINUE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1011-expect) | HTTP | 7 | 8 | 10 | 3 | 0 | 0 | 1 | 2 | 1 |
| [`HTTP-FIELDS-TOO-LARGE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#54-field-limits) | HTTP | 0 | 7 | 0 | 0 | 0 | 0 | 0 | 6 | 0 |
| [`HTTP-FRAMING-ERROR-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 46 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| [`HTTP-HEAD-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#86-content-length) | HTTP | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-HEAD-NO-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#932-head) | HTTP | 0 | 0 | 55 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-HOST-DUPLICATE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#32-request-target) | HTTP | 0 | 0 | 6 | 0 | 6 | 0 | 6 | 0 | 0 |
| [`HTTP-HOST-INVALID`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#32-request-target) | HTTP | 4 | 45 | 42 | 0 | 42 | 36 | 42 | 6 | 42 |
| [`HTTP-HOST-MISSING`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#32-request-target) | HTTP | 0 | 7 | 6 | 0 | 0 | 0 | 7 | 0 | 0 |
| [`HTTP-LIST-EMPTY-ELEMENTS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#5612-recipient-requirements) | HTTP | 5 | 0 | 2 | 0 | 4 | 7 | 2 | 6 | 0 |
| [`HTTP-METHOD-SPECIFIC-TARGET-FORMS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#71-determining-the-target-resource) | HTTP | 1 | 2 | 2 | 0 | 2 | 3 | 3 | 0 | 3 |
| [`HTTP-MISDIRECTED-HTTPS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#74-rejecting-misdirected-requests) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-NO-1XX-TO-1.0`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#152-informational-1xx) | HTTP | 3 | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-NO-CONTENT-STATUS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | HTTP | 21 | 28 | 44 | 0 | 28 | 9 | 0 | 12 | 0 |
| [`HTTP-NON-PERSISTENT-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#93-persistence) | HTTP | 0 | 7 | 0 | 0 | 0 | 0 | 4 | 1 | 0 |
| [`HTTP-OBS-FOLD`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#52-obsolete-line-folding) | HTTP | 0 | 0 | 1 | 0 | 0 | 3 | 0 | 0 | 0 |
| [`HTTP-OCTET-PARSING`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#22-message-parsing) | HTTP | 1 | 82 | 3 | 0 | 0 | 0 | 0 | 56 | 1 |
| [`HTTP-PIPELINE-ORDER`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#932-pipelining) | HTTP | 48 | 0 | 1 | 0 | 42 | 11 | 15 | 20 | 0 |
| [`HTTP-READ-BODY-OR-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#93-persistence) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-RESPONSE-205-NO-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1536-205-reset-content) | HTTP | 15 | 0 | 19 | 0 | 15 | 12 | 12 | 7 | 15 |
| [`HTTP-RESPONSE-206-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1537-206-partial-content) | HTTP | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-304-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1545-304-not-modified) | HTTP | 4 | 9 | 0 | 0 | 0 | 6 | 6 | 0 | 6 |
| [`HTTP-RESPONSE-405-ALLOW`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1021-allow) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 16 | 1 |
| [`HTTP-RESPONSE-CHUNKED-ONCE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-RESPONSE-CONTENT-LENGTH-304`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#86-content-length) | HTTP | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-HOP-FIELD-LISTED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#761-connection) | HTTP | 0 | 0 | 9 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#5611-sender-requirements) | HTTP | 1 | 0 | 1 | 0 | 0 | 0 | 3 | 0 | 0 |
| [`HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#62-content-length) | HTTP | 5 | 0 | 13 | 0 | 13 | 0 | 0 | 11 | 0 |
| [`HTTP-RESPONSE-STATUS-RANGE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#15-status-codes) | HTTP | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#22-requirements-notation) | HTTP | 33 | 13 | 78 | 0 | 17 | 2 | 14 | 27 | 1 |
| [`HTTP-RESPONSE-TE-NEGOTIATED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1014-te) | HTTP | 16 | 0 | 16 | 0 | 16 | 6 | 6 | 9 | 0 |
| [`HTTP-RESPONSE-TRANSFER-CODING-FINAL`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 23 | 0 | 11 | 0 | 23 | 0 | 0 | 11 | 0 |
| [`HTTP-RESPONSE-VERSION-CONFORMANT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#62-control-data) | HTTP | 14 | 0 | 0 | 0 | 11 | 0 | 11 | 8 | 0 |
| [`HTTP-TARGET-ABSOLUTE-FORM`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#322-absolute-form) | HTTP | 12 | 6 | 3 | 0 | 10 | 0 | 6 | 1 | 10 |
| [`HTTP-TARGET-TOO-LONG`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#3-request-line) | HTTP | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-TRAILER-NOT-MERGED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#651-limitations-on-use-of-trailers) | HTTP | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 0 | 13 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 1 | 3 | 0 | 0 | 1 | 15 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-IN-1.0`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 1 | 3 | 0 | 0 | 0 | 4 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-NOT-CHUNKED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | HTTP | 25 | 46 | 34 | 0 | 0 | 37 | 4 | 36 | 0 |
| [`HTTP-UPGRADE-101-HEADER`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#78-upgrade) | HTTP | 2 | 3 | 3 | 0 | 2 | 2 | 2 | 1 | 0 |
| [`HTTP-UPGRADE-IGNORED-IN-1.0`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#78-upgrade) | HTTP | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-UPGRADE-ONLY-OFFERED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#78-upgrade) | HTTP | 2 | 4 | 3 | 0 | 2 | 2 | 2 | 1 | 0 |
| [`HTTP-URI-EMPTY-HOST`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#421-http-uri-scheme) | HTTP | 6 | 4 | 0 | 0 | 5 | 5 | 3 | 0 | 5 |
| [`HTTP-VERSION-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#23-http-version) | HTTP | 0 | 1 | 6 | 0 | 0 | 0 | 0 | 3 | 0 |
| [`RACK-APP-INVOKED-ONCE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-application) | Rack | 9 | 27 | 86 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-BODY-CLOSED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-body) | Rack | 0 | 4 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-EARLY-HINTS-PAYLOAD`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#early-hints) | Rack | 2 | 0 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-CGI-STRING-VALUES`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#cgi-variables) | Rack | 0 | 27 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-CONTENT-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#content_type) | Rack | 7 | 23 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-HTTP-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#http_-headers) | Rack | 3 | 418 | 3 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-NO-HTTP-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#http_-headers) | Rack | 4 | 9 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-PATH-INFO`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#path_info) | Rack | 5 | 5 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-RACK-PREFIX-RESERVED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#cgi-variables) | Rack | 931 | 0 | 968 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-INPUT-BODY`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-input-stream) | Rack | 7 | 51 | 14 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-INPUT-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-input-stream) | Rack | 0 | 0 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-PATH-INFO-FORM`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#path_info) | Rack | 12 | 26 | 5 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-PROTOCOL`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#rackprotocol) | Rack | 0 | 7 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-DELIVERED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-response) | Rack | 23 | 54 | 6 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-FINISHED-ERROR`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#rackresponse_finished) | Rack | 7 | 5 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-RACK-HEADERS-HIDDEN`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-headers) | Rack | 0 | 0 | 7 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-STATUS-INTEGER`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-status) | Rack | 1 | 1 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RFC3875-SERVER-PORT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/rfc3875.md#4115-server_port) | Rack | 911 | 936 | 946 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-SERVER-NAME`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#server_name) | Rack | 0 | 381 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-SERVER-PORT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#server_port) | Rack | 3 | 22 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-STREAMING-BODY-CALL`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#streaming-body) | Rack | 0 | 4 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-URL-SCHEME`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#rackurl_scheme) | Rack | 0 | 8 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`SEC-BODY-ERROR-NOT-COMPLETED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-body-error-not-completed) | Security policy | 11 | 7 | 12 | 3 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-FIELD-LINE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-field-line-syntax) | Security policy | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 0 |
| [`SEC-FIELD-NAME-UNDERSCORE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-field-name-underscore) | Security policy | 0 | 12 | 0 | 0 | 19 | 19 | 19 | 0 | 8 |
| [`SEC-FIELD-VALUE-CONTROL`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-field-value-control) | Security policy | 3 | 13 | 0 | 0 | 0 | 1 | 0 | 8 | 1 |
| [`SEC-FRAMING-AGREEMENT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-framing-agreement) | Security policy | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 0 |
| [`SEC-OBS-FOLD`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-obs-fold) | Security policy | 1 | 0 | 5 | 0 | 0 | 7 | 0 | 1 | 0 |
| [`SEC-REQUEST-LINE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-request-line-syntax) | Security policy | 0 | 0 | 1 | 0 | 3 | 0 | 0 | 1 | 0 |
| [`SEC-REQUEST-STREAMING-NOT-BUFFERED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-request-streaming-not-buffered) | Security policy | 6 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-RESPONSE-FIELD-INJECTION`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-response-field-injection) | Security policy | 0 | 8 | 0 | 0 | 0 | 1 | 0 | 7 | 0 |
| [`SEC-RESPONSE-LENGTH-MISMATCH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-response-length-mismatch) | Security policy | 13 | 0 | 8 | 0 | 11 | 0 | 10 | 9 | 0 |
| [`SEC-RESPONSE-STATUS-INVALID`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-response-status-invalid) | Security policy | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-TARGET-CONTROL-OCTET`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-target-control-octet) | Security policy | 0 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-transfer-encoding-and-content-length) | Security policy | 0 | 0 | 14 | 0 | 0 | 13 | 14 | 0 | 0 |
| [`SEC-VERSION-MAJOR`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/security.md#sec-version-major) | Security policy | 0 | 8 | 8 | 0 | 4 | 1 | 0 | 0 | 0 |

Numbers are failing scenarios for each violated requirement; a single invariant can fail many scenarios. `n/a` indicates Rack requirements that do not apply to HTTP-only servers. Each requirement's text and citation is printed by `rack-proof requirements`.

## Recommendations not followed

These are "should"-level requirements. They do not affect a server's result.

| Recommendation | puma | falcon | pitchfork | raptor | node | go | hyper | nginx | verilith |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`HTTP-1.0-BODY-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#722-length) | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| [`HTTP-1.0-POST-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#83-post) | 7 | 7 | 6 | 7 | 7 | 7 | 7 | 5 | 7 |
| [`HTTP-1.0-REQUEST-LINE-TOLERANT`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#b-tolerant-applications) | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNKED-PARAMETERS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#71-chunked-transfer-coding) | 0 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CLIENT-CLOSE-HONORED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#95-failures-and-timeouts) | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CLOSE-ANNOUNCED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1011-expect) | 11 | 0 | 0 | 0 | 0 | 0 | 2 | 4 | 0 |
| [`HTTP-COMPRESSION-CODING-PARAMS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#72-transfer-codings-for-compression) | 0 | 2 | 2 | 0 | 2 | 0 | 2 | 0 | 0 |
| [`HTTP-CONNECTION-CLOSE-ANNOUNCED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#96-tear-down) | 0 | 10 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-ERROR-RESPONSE-EXPLANATION`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#155-client-error-4xx) | 526 | 0 | 373 | 561 | 414 | 10 | 293 | 0 | 0 |
| [`HTTP-HEAD-SAME-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#932-head) | 0 | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-LEADING-EMPTY-LINE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#22-message-parsing) | 3 | 3 | 3 | 3 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-LINGERING-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc1945.md#94-client-error-4xx) | 1 | 1 | 0 | 1 | 1 | 2 | 0 | 0 | 2 |
| [`HTTP-MALFORMED-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#22-message-parsing) | 91 | 33 | 3 | 0 | 0 | 38 | 38 | 21 | 1 |
| [`HTTP-METHOD-NOT-IMPLEMENTED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#91-overview) | 10 | 11 | 10 | 1 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-PERSISTENT-CONNECTIONS`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#93-persistence) | 12 | 13 | 128 | 17 | 7 | 7 | 15 | 8 | 2 |
| [`HTTP-REQUEST-LINE-8000`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#41-uri-references) | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-REQUEST-TARGET-INVALID`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#32-request-target) | 18 | 30 | 9 | 6 | 20 | 10 | 21 | 9 | 21 |
| [`HTTP-RESPONSE-206-IF-RANGE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1537-206-partial-content) | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-COMMON-FORM`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#563-whitespace) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-RESPONSE-CONTENT-LENGTH-KNOWN`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#86-content-length) | 0 | 0 | 81 | 0 | 98 | 8 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-CONTENT-TYPE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#83-content-type) | 10 | 0 | 15 | 0 | 12 | 6 | 11 | 6 | 420 |
| [`HTTP-RESPONSE-LENGTH-DELIMITED`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#63-message-body-length) | 22 | 0 | 302 | 13 | 310 | 227 | 0 | 5 | 0 |
| [`HTTP-RESPONSE-OPTIONS-ALLOW`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#937-options) | 0 | 1 | 2 | 0 | 0 | 2 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-VERSION`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#62-control-data) | 113 | 0 | 0 | 115 | 0 | 107 | 104 | 0 | 0 |
| [`HTTP-TARGET-USERINFO`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#424-deprecation-of-userinfo-in-https-uris) | 6 | 6 | 5 | 0 | 6 | 6 | 6 | 0 | 6 |
| [`HTTP-TRANSFER-CODING-UNKNOWN`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9112.md#61-transfer-encoding) | 1 | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 1 |
| [`HTTP-VERSION-MAJOR`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/http/rfc9110.md#1566-505-http-version-not-supported) | 0 | 0 | 0 | 0 | 4 | 0 | 8 | 4 | 8 |
| [`RACK-ENV-HTTP-CORRESPONDENCE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#http_-headers) | 0 | 0 | 968 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-PROTOCOL-UPGRADE`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#the-rackprotocol-header) | 0 | 7 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-URL-SCHEME-LAST-HOP`](https://github.com/nateberkopec/rack-proof/blob/7dc467b9fb439055a51b5d5a7b747e3e7ca14088/docs/rack/SPEC.md#rackurl_scheme) | 1 | 14 | 7 | 1 | n/a | n/a | n/a | n/a | n/a |
