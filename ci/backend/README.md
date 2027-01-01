# Backend transport recorders

The inert HTTP and FastCGI recorders come from nginx-http-shield-module.
Run the test suite with Python 3.11 or later.

```sh
python3 -B ci/backend/test_recorders.py
```

The servers retain the received request wire and body and return a fixed
response. The HTTP recorder checks the request line, unique header fields,
body size and complete receipt. The FastCGI recorder reassembles PARAMS and
STDIN across records and checks parameter uniqueness and termination. Both
enforce read deadlines and byte limits. FastCGI requests also have a record
limit. Receipts appear after the response is written and the connection closes
successfully. The servers join their connection tasks at shutdown.

The suite covers complete, empty, fragmented and invalid messages, and
exercises the callback regression's completion and attribution checks.
The live regression runs in the normal module client CI stage. To run just
the recorder and callback checks, use the built nginx and WAF module.

```sh
ci/callback/check.sh .build/nginx-<version>/objs/nginx target/release/libngx_http_waf_module.so
```
