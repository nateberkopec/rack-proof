# Conformance results

Results of Rack Proof 1.0.0 for the servers it currently targets.
CI publishes these results for every push to main, as the `results` artifact
and GitHub Pages site of the "Conformance results" workflow;
`rake report results` writes `tmp/site/` locally.

| Server | Version | Requirements | HTTP | Rack | Security policy | Scenarios | Unsupported |
| --- | --- | ---: | --- | --- | --- | ---: | ---: |
| puma | 8.2.1 | 106 / 164 (65%) | **fail** (52/88) | **fail** (41/57) | **fail** (13/19) | 1686 | 6 |
| falcon | 0.58.0 | 99 / 164 (60%) | **fail** (49/88) | **fail** (37/57) | **fail** (13/19) | 1686 | 6 |
| pitchfork | 0.19.1 | 101 / 164 (62%) | **fail** (48/88) | **fail** (41/57) | **fail** (12/19) | 1686 | 6 |
| raptor | 0.29.4 | 153 / 164 (93%) | **fail** (80/88) | **fail** (56/57) | **fail** (17/19) | 1686 | 6 |
| node | 26.15.1 (llhttp 9.5.0) | 77 / 107 (72%) | **fail** (62/88) | n/a | **fail** (15/19) | 1686 | 339 |
| go | 1.27.5 | 80 / 107 (75%) | **fail** (67/88) | n/a | **fail** (13/19) | 1686 | 339 |
| hyper | 1.13.1 (httparse 1.10.1) | 82 / 107 (77%) | **fail** (67/88) | n/a | **fail** (15/19) | 1686 | 339 |
| nginx | 1.31.11 | 73 / 107 (68%) | **fail** (61/88) | n/a | **fail** (12/19) | 1686 | 339 |
| verilith | 0.1.0 (verilith-http 0.1.0) | 95 / 107 (89%) | **fail** (77/88) | n/a | **fail** (18/19) | 1686 | 339 |

## Requirements violated

| Requirement | Category | puma | falcon | pitchfork | raptor | node | go | hyper | nginx | verilith |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`HTTP-1.0-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#93-persistence) | HTTP | 1 | 17 | 7 | 0 | 2 | 0 | 0 | 0 | 0 |
| [`HTTP-1.0-FULL-MESSAGE-FORMAT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#41-message-types) | HTTP | 13 | 12 | 35 | 17 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-1.0-KEEP-ALIVE-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#93-persistence) | HTTP | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-1.0-RESPONSE-EMPTY-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#72-entity-body) | HTTP | 7 | 0 | 16 | 0 | 16 | 1 | 0 | 0 | 0 |
| [`HTTP-1.0-STATUS-LINE-FORMAT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#61-status-line) | HTTP | 1 | 0 | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-AUTHORITY-FORM-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#323-authority-form) | HTTP | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-BODY-INCOMPLETE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 9 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNK-EXT-IGNORED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#711-chunk-extensions) | HTTP | 0 | 13 | 10 | 0 | 1 | 1 | 0 | 9 | 0 |
| [`HTTP-CHUNK-SIZE-OVERFLOW`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#71-chunked-transfer-coding) | HTTP | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNKED-MALFORMED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#71-chunked-transfer-coding) | HTTP | 1 | 48 | 11 | 0 | 2 | 43 | 43 | 36 | 0 |
| [`HTTP-CLOSE-AFTER-CLOSE-SENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#96-tear-down) | HTTP | 8 | 1 | 26 | 6 | 14 | 3 | 0 | 1 | 0 |
| [`HTTP-CONNECT-REJECT-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9931.md#8-requirements-for-http-connect) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 23 |
| [`HTTP-CONNECT-RESPONSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#936-connect) | HTTP | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 29 |
| [`HTTP-CONNECTION-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#96-tear-down) | HTTP | 2 | 24 | 10 | 0 | 2 | 0 | 0 | 0 | 0 |
| [`HTTP-CONNECTION-NO-CARRYOVER`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#33-connections-clients-and-servers) | HTTP | 0 | 0 | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CONTENT-LENGTH-REPEATED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#86-content-length) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| [`HTTP-DATE-ORIGIN`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#661-date) | HTTP | 1 | 1323 | 368 | 0 | 446 | 240 | 1 | 1 | 0 |
| [`HTTP-EXPECT-CONTINUE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1011-expect) | HTTP | 7 | 8 | 10 | 3 | 0 | 0 | 1 | 2 | 1 |
| [`HTTP-FIELDS-TOO-LARGE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#54-field-limits) | HTTP | 0 | 5 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-FRAMING-ERROR-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 48 | 0 | 0 | 0 | 0 | 4 | 0 | 0 |
| [`HTTP-HEAD-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#86-content-length) | HTTP | 1 | 12 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-HEAD-NO-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#932-head) | HTTP | 9 | 10 | 123 | 6 | 0 | 4 | 0 | 0 | 4 |
| [`HTTP-HOST-DUPLICATE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#32-request-target) | HTTP | 0 | 0 | 7 | 0 | 7 | 0 | 7 | 0 | 0 |
| [`HTTP-HOST-INVALID`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#32-request-target) | HTTP | 2 | 43 | 39 | 0 | 39 | 33 | 39 | 4 | 39 |
| [`HTTP-HOST-MISSING`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#32-request-target) | HTTP | 0 | 7 | 6 | 0 | 0 | 0 | 7 | 0 | 0 |
| [`HTTP-LINE-TERMINATOR`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#22-message-parsing) | HTTP | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-LIST-EMPTY-ELEMENTS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#5612-recipient-requirements) | HTTP | 5 | 0 | 2 | 0 | 4 | 7 | 2 | 8 | 0 |
| [`HTTP-METHOD-SPECIFIC-TARGET-FORMS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#71-determining-the-target-resource) | HTTP | 1 | 2 | 2 | 0 | 2 | 3 | 3 | 0 | 3 |
| [`HTTP-NO-1XX-TO-1.0`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#152-informational-1xx) | HTTP | 30 | 17 | 31 | 18 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-NO-CHUNKED-TO-1.0`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 34 | 0 | 34 | 0 | 6 | 0 | 0 | 6 | 0 |
| [`HTTP-NO-CONTENT-STATUS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | HTTP | 47 | 54 | 64 | 0 | 14 | 3 | 2 | 9 | 0 |
| [`HTTP-OBS-FOLD`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#52-obsolete-line-folding) | HTTP | 0 | 0 | 1 | 0 | 0 | 2 | 0 | 0 | 0 |
| [`HTTP-OCTET-PARSING`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#22-message-parsing) | HTTP | 3 | 95 | 7 | 0 | 0 | 0 | 0 | 69 | 0 |
| [`HTTP-PIPELINE-ORDER`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#932-pipelining) | HTTP | 43 | 13 | 24 | 12 | 22 | 5 | 5 | 15 | 0 |
| [`HTTP-READ-BODY-OR-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#93-persistence) | HTTP | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-205-NO-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1536-205-reset-content) | HTTP | 13 | 5 | 18 | 0 | 2 | 2 | 2 | 2 | 2 |
| [`HTTP-RESPONSE-206-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1537-206-partial-content) | HTTP | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-304-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1545-304-not-modified) | HTTP | 4 | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-405-ALLOW`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1021-allow) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 15 | 0 |
| [`HTTP-RESPONSE-CHUNKED-ONCE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-RESPONSE-CONTENT-LENGTH-304`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#86-content-length) | HTTP | 0 | 17 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-FIELD-NOT-REPEATED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#53-field-order) | HTTP | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 3 |
| [`HTTP-RESPONSE-HOP-FIELD-LISTED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#761-connection) | HTTP | 0 | 0 | 38 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-LIST-NO-EMPTY-ELEMENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#5611-sender-requirements) | HTTP | 4 | 0 | 4 | 0 | 1 | 0 | 1 | 1 | 0 |
| [`HTTP-RESPONSE-NO-CONTENT-LENGTH-WITH-TE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#62-content-length) | HTTP | 18 | 0 | 33 | 0 | 8 | 0 | 0 | 9 | 0 |
| [`HTTP-RESPONSE-STATUS-RANGE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#15-status-codes) | HTTP | 23 | 28 | 28 | 34 | 4 | 4 | 0 | 3 | 0 |
| [`HTTP-RESPONSE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#22-requirements-notation) | HTTP | 54 | 38 | 123 | 34 | 10 | 2 | 7 | 24 | 0 |
| [`HTTP-RESPONSE-TE-NEGOTIATED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1014-te) | HTTP | 12 | 0 | 12 | 0 | 3 | 1 | 1 | 3 | 0 |
| [`HTTP-RESPONSE-TRANSFER-CODING-FINAL`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 12 | 0 | 0 | 0 | 4 | 0 | 0 | 6 | 0 |
| [`HTTP-RESPONSE-VERSION-CONFORMANT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#62-control-data) | HTTP | 6 | 2 | 8 | 0 | 3 | 0 | 3 | 3 | 0 |
| [`HTTP-TARGET-ABSOLUTE-FORM`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#322-absolute-form) | HTTP | 11 | 6 | 3 | 0 | 9 | 0 | 5 | 1 | 9 |
| [`HTTP-TARGET-TOO-LONG`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#3-request-line) | HTTP | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-AND-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | HTTP | 0 | 0 | 12 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 1 | 1 | 0 | 0 | 1 | 14 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-IN-1.0`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | HTTP | 1 | 1 | 0 | 0 | 0 | 2 | 0 | 0 | 0 |
| [`HTTP-TRANSFER-ENCODING-NOT-CHUNKED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | HTTP | 25 | 48 | 35 | 0 | 0 | 38 | 4 | 37 | 0 |
| [`HTTP-UPGRADE-101-HEADER`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#78-upgrade) | HTTP | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-UPGRADE-IGNORED-IN-1.0`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#78-upgrade) | HTTP | 18 | 30 | 19 | 0 | 4 | 4 | 4 | 3 | 0 |
| [`HTTP-UPGRADE-ONLY-OFFERED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#78-upgrade) | HTTP | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-URI-EMPTY-HOST`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#421-http-uri-scheme) | HTTP | 7 | 6 | 0 | 0 | 7 | 7 | 5 | 0 | 7 |
| [`HTTP-VERSION-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#23-http-version) | HTTP | 0 | 1 | 6 | 0 | 0 | 0 | 0 | 3 | 0 |
| [`RACK-APP-INVOKED-ONCE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-application) | Rack | 14 | 36 | 81 | 1 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-BODY-CLOSED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-body) | Rack | 0 | 10 | 16 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-BODY-TO-PATH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-body) | Rack | 1 | 0 | 11 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-EARLY-HINTS-PAYLOAD`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#early-hints) | Rack | 11 | 0 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-CGI-STRING-VALUES`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#cgi-variables) | Rack | 0 | 25 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-CONTENT-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#content_type) | Rack | 7 | 24 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-HTTP-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#http_-headers) | Rack | 5 | 428 | 5 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-NO-HTTP-CONTENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#http_-headers) | Rack | 4 | 9 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-PATH-INFO`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#path_info) | Rack | 4 | 3 | 24 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-QUERY-STRING`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#query_string) | Rack | 0 | 3 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-RACK-PREFIX-RESERVED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#cgi-variables) | Rack | 1119 | 0 | 1154 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-ENV-REQUEST-METHOD`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#request_method) | Rack | 0 | 0 | 11 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-INPUT-BODY`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-input-stream) | Rack | 7 | 74 | 14 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-INPUT-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-input-stream) | Rack | 0 | 0 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-PARTIAL-HIJACK`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#partial-hijack) | Rack | 12 | 12 | 2 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-PATH-INFO-FORM`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#path_info) | Rack | 0 | 8 | 2 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-PROTOCOL`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#rackprotocol) | Rack | 0 | 11 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-DELIVERED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-response) | Rack | 26 | 101 | 22 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-FINISHED-ERROR`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#rackresponse_finished) | Rack | 7 | 5 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-RACK-HEADERS-HIDDEN`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-headers) | Rack | 0 | 0 | 5 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-STATUS-INTEGER`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-status) | Rack | 1 | 1 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RFC3875-SERVER-PORT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/rfc3875.md#4115-server_port) | Rack | 1099 | 1122 | 1132 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-SERVER-NAME`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#server_name) | Rack | 0 | 380 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-SERVER-PORT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#server_port) | Rack | 3 | 23 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-STREAMING-BODY-CALL`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#streaming-body) | Rack | 0 | 10 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-STREAMING-BODY-WRITE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#streaming-body) | Rack | 1 | 0 | 11 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-URL-SCHEME`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#rackurl_scheme) | Rack | 0 | 8 | 0 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`SEC-BODY-ERROR-NOT-COMPLETED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-body-error-not-completed) | Security policy | 20 | 13 | 26 | 3 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-FIELD-LINE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-field-line-syntax) | Security policy | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 7 | 0 |
| [`SEC-FIELD-NAME-UNDERSCORE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-field-name-underscore) | Security policy | 0 | 8 | 0 | 0 | 16 | 16 | 16 | 0 | 5 |
| [`SEC-FIELD-VALUE-CONTROL`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-field-value-control) | Security policy | 3 | 14 | 0 | 0 | 0 | 0 | 0 | 8 | 0 |
| [`SEC-FRAMING-AGREEMENT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-framing-agreement) | Security policy | 0 | 0 | 0 | 0 | 0 | 1 | 1 | 1 | 0 |
| [`SEC-OBS-FOLD`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-obs-fold) | Security policy | 1 | 0 | 6 | 0 | 0 | 7 | 0 | 1 | 0 |
| [`SEC-REQUEST-LINE-SYNTAX`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-request-line-syntax) | Security policy | 0 | 0 | 1 | 0 | 3 | 0 | 0 | 1 | 0 |
| [`SEC-REQUEST-STREAMING-NOT-BUFFERED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-request-streaming-not-buffered) | Security policy | 6 | 0 | 0 | 7 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-RESPONSE-FIELD-INJECTION`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-response-field-injection) | Security policy | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 8 | 0 |
| [`SEC-RESPONSE-LENGTH-MISMATCH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-response-length-mismatch) | Security policy | 9 | 0 | 5 | 0 | 7 | 0 | 6 | 7 | 0 |
| [`SEC-RESPONSE-STATUS-INVALID`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-response-status-invalid) | Security policy | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-TARGET-CONTROL-OCTET`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-target-control-octet) | Security policy | 0 | 10 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`SEC-TRANSFER-ENCODING-AND-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-transfer-encoding-and-content-length) | Security policy | 0 | 0 | 13 | 0 | 0 | 12 | 13 | 0 | 0 |
| [`SEC-VERSION-MAJOR`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/security.md#sec-version-major) | Security policy | 0 | 7 | 8 | 0 | 4 | 1 | 0 | 0 | 0 |

Numbers are failing scenarios for each violated requirement; a single invariant can fail many scenarios. `n/a` indicates Rack requirements that do not apply to HTTP-only servers. Each requirement's text and citation is printed by `rack-proof requirements`.

## Recommendations not followed

These are "should"-level requirements. They do not affect a server's result.

| Recommendation | puma | falcon | pitchfork | raptor | node | go | hyper | nginx | verilith |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [`HTTP-1.0-BODY-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#722-length) | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| [`HTTP-1.0-POST-CONTENT-LENGTH`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#83-post) | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |
| [`HTTP-1.0-REQUEST-LINE-TOLERANT`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#b-tolerant-applications) | 1 | 1 | 1 | 1 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CHUNKED-PARAMETERS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#71-chunked-transfer-coding) | 0 | 15 | 15 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CLIENT-CLOSE-HONORED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#95-failures-and-timeouts) | 0 | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-CLOSE-ANNOUNCED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1011-expect) | 25 | 19 | 0 | 0 | 0 | 2 | 7 | 0 | 0 |
| [`HTTP-COMPRESSION-CODING-PARAMS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#72-transfer-codings-for-compression) | 0 | 2 | 2 | 0 | 2 | 0 | 2 | 0 | 0 |
| [`HTTP-CONNECTION-CLOSE-ANNOUNCED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#96-tear-down) | 0 | 21 | 1 | 0 | 3 | 2 | 4 | 2 | 0 |
| [`HTTP-DATE-ACCURATE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#661-date) | 2 | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-ERROR-RESPONSE-EXPLANATION`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#155-client-error-4xx) | 528 | 0 | 374 | 557 | 405 | 10 | 282 | 0 | 0 |
| [`HTTP-HEAD-SAME-FIELDS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#932-head) | 0 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-LEADING-EMPTY-LINE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#22-message-parsing) | 2 | 2 | 2 | 2 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-LINGERING-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc1945.md#94-client-error-4xx) | 1 | 1 | 0 | 1 | 1 | 2 | 0 | 0 | 4 |
| [`HTTP-MALFORMED-CLOSE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#22-message-parsing) | 93 | 29 | 4 | 0 | 0 | 36 | 37 | 27 | 0 |
| [`HTTP-METHOD-NOT-IMPLEMENTED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#91-overview) | 9 | 9 | 8 | 1 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-PERSISTENT-CONNECTIONS`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#93-persistence) | 29 | 30 | 133 | 50 | 7 | 5 | 15 | 2 | 2 |
| [`HTTP-REQUEST-LINE-8000`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#41-uri-references) | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| [`HTTP-REQUEST-TARGET-INVALID`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#32-request-target) | 18 | 30 | 12 | 7 | 20 | 12 | 22 | 10 | 22 |
| [`HTTP-RESPONSE-206-IF-RANGE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1537-206-partial-content) | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-COMMON-FORM`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#563-whitespace) | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| [`HTTP-RESPONSE-CONTENT-LENGTH-KNOWN`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#86-content-length) | 0 | 0 | 79 | 0 | 121 | 8 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-CONTENT-TYPE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#83-content-type) | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 403 |
| [`HTTP-RESPONSE-LENGTH-DELIMITED`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#63-message-body-length) | 25 | 0 | 304 | 20 | 307 | 224 | 0 | 2 | 0 |
| [`HTTP-RESPONSE-OPTIONS-ALLOW`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#937-options) | 0 | 0 | 0 | 0 | 0 | 4 | 0 | 0 | 0 |
| [`HTTP-RESPONSE-VERSION`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#62-control-data) | 223 | 0 | 0 | 228 | 0 | 122 | 120 | 0 | 0 |
| [`HTTP-TARGET-USERINFO`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#424-deprecation-of-userinfo-in-https-uris) | 5 | 5 | 4 | 0 | 5 | 5 | 5 | 0 | 5 |
| [`HTTP-TRANSFER-CODING-UNKNOWN`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9112.md#61-transfer-encoding) | 1 | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 1 |
| [`HTTP-VERSION-MAJOR`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/http/rfc9110.md#1566-505-http-version-not-supported) | 0 | 1 | 0 | 0 | 4 | 0 | 8 | 4 | 8 |
| [`RACK-ENV-HTTP-CORRESPONDENCE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#http_-headers) | 0 | 0 | 1154 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-RESPONSE-PROTOCOL-UPGRADE`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#the-rackprotocol-header) | 1 | 21 | 1 | 0 | n/a | n/a | n/a | n/a | n/a |
| [`RACK-URL-SCHEME-LAST-HOP`](https://github.com/nateberkopec/rack-proof/blob/e676d500a6571b759aa7ff3e8b7bc8b016b50aa2/docs/rack/SPEC.md#rackurl_scheme) | 1 | 11 | 4 | 1 | n/a | n/a | n/a | n/a | n/a |
