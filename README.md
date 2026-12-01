# cl-transport

How bytes travel, in Common Lisp: the org's TCP and UDP sockets, its HTTP server, an
event loop, one `DIAL` for every outbound carrier (direct, SOCKS5, HTTP CONNECT, Tor), a
gate that records and polices every connection the image opens, a pure TCP engine for
links with no kernel TCP, and STUN/TURN/ICE for getting across NATs.

It is the canonical home for **TCP sockets** (`cl-transport/sockets`) and the **HTTP
server** (`cl-transport/http-server`): see the workspace's `AGENTS.md`, section 2.
Nothing in the org uses usocket or hunchentoot; this is what replaced them. It is
written against `sb-bsd-sockets` and `SB-SYS:WAIT-UNTIL-FD-USABLE`, which modus
provides too, so the same code runs on SBCL and on hosted modus. No FFI.

## Systems

Each piece is its own ASDF system, so a caller takes only what it needs. Most have no
dependencies beyond SBCL's contribs.

| system | what it is | needs |
|---|---|---|
| `cl-transport/sockets` | UDP (one socket, many peers, per-peer queues) and TCP (its own receive buffer, deadline reads, `tcp-socket-stream` for a Lisp stream), and `wait-readable` across any mix of them | sb-bsd-sockets |
| `cl-transport/http-server` | a thin HTTP/1.1 server: routes, static files, server-sent events, one request per connection | `/sockets` |
| `cl-transport/loop` | one thread, many sockets: watches, timers, `post` from other threads | `/sockets` |
| `cl-transport/tcp` | a pure TCP client engine (RFC 9293 subset, IPv6 pseudo-header checksums): segments in, segments out, time passed in | nothing |
| `cl-transport/listeners` | TCP and UNIX-domain listeners, socket files and their modes, stale-socket reclaim, peer credentials | sb-bsd-sockets, sb-posix |
| `cl-transport` | `DIAL` (`:direct`, `:socks5`, `:http-connect`, or a registered backend) and `EXPOSE`, its inbound mirror; and the gate ([docs/GATE.md](docs/GATE.md)) | sb-bsd-sockets, `/listeners` |
| `cl-transport/ice` | STUN (RFC 5389), TURN (RFC 5766/8656) and ICE (RFC 8445), threaded or on the event loop | bordeaux-threads, seal, cram, `/loop` |

Tor is a backend, not a dependency: load `cl-tor-transport` (in the cl-tor repo) and
`(dial host port :transport :tor)` works.

## Quick start

Put this checkout beside the org's other repos (or anywhere ASDF looks) and load the
piece you need.

TCP, both ends:

```lisp
(asdf:load-system "cl-transport/sockets")
(use-package :cl-transport.sockets)

(let* ((l (tcp-listen))                                ; 127.0.0.1, an ephemeral port
       (c (tcp-connect "127.0.0.1" (tcp-listener-port l)))
       (a (tcp-accept l :timeout-ms 1000)))
  (tcp-write c (map '(vector (unsigned-byte 8)) #'char-code "hello"))
  (wait-readable (list a) 1000)
  (print (map 'string #'code-char (tcp-read-available a)))   ; "hello"
  (tcp-close c) (tcp-close a) (tcp-listener-close l))
```

`tcp-socket-stream` gives a Lisp stream over a socket (binary, or `:element-type
'character` for a text protocol), and `tcp-shutdown` wakes another thread blocked
reading it.

An HTTP server:

```lisp
(asdf:load-system "cl-transport/http-server")

(defpackage #:hello (:use #:cl) (:local-nicknames (#:http #:cl-transport.http-server)))
(in-package #:hello)

(defun greet (request)
  (setf (http:reply-content-type request) "text/plain")
  (format nil "hello, ~a~%" (or (http:query-param request "name") "world")))

(defparameter *server*
  (http:start-server :port 8080 :routes `(("GET" "/hello" ,#'greet))))
;; curl 'http://127.0.0.1:8080/hello?name=you'
;; (http:add-static *server* "/" #p"public/")  to serve a directory
;; (http:stop-server *server*)                 closes the listener and every connection
```

A handler returns the body (a string or octets), or answers itself with `respond`,
`respond-file`, or `start-event-stream` and `send-event` for server-sent events. It
listens on loopback unless given another `:host`.

An outbound connection, however it travels:

```lisp
(asdf:load-system "cl-transport")
(multiple-value-bind (stream close) (cl-transport:dial "example.com" 80)
  ...                                                  ; a binary stream
  (funcall close))
;; :transport :socks5 with cl-transport:*socks-proxy*, :http-connect with *http-proxy*
```

## Tests

```sh
bin/test
```

runs every offline suite, about 20 seconds: the sockets, the HTTP server (also against
curl and Python's http.client, where they exist), the TCP engine against a scripted
peer, the gate and its hooks, the SOCKS5 and HTTP CONNECT carriers against loopback
proxies, the event loop, and TURN upkeep against a stand-in server. Every socket is on
127.0.0.1; nothing reaches the network.

Each suite is a script that runs in a fresh image (`test/suites.lisp` says why), so a
single one runs on its own too, on either Lisp:

```sh
${LISP:-sbcl} --script inspect/sockets.lisp
modus --script inspect/http-server.lisp
```

`bin/test` runs on `$LISP` (default `sbcl`): `LISP=modus bin/test`. In a running image,
`(asdf:test-system "cl-transport")` is the same thing.

cl-transport is a library: it has no command of its own.

## Layout

```
src/
  sockets          UDP and TCP on sb-bsd-sockets; WAIT-READABLE
  http-server      the HTTP/1.1 server
  loop             the event loop
  tcp              the pure TCP engine
  listeners        TCP and UNIX listeners, socket files, peer credentials
  connect          the one TCP connect every carrier goes through
  transport        DIAL and REGISTER-TRANSPORT
  socks-client     the :socks5 carrier
  http-connect-client  the :http-connect carrier
  inbound          EXPOSE and REGISTER-LISTENER
  gate*            the gate: policy, the record, the hooks (docs/GATE.md)
  stun turn ice ice-loop ice-packages   NAT traversal
inspect/           the suites, one script each
test/              the event loop and TURN upkeep suites; suites.lisp runs them all
bin/test           every suite
```

## License

MIT. See [LICENSE](LICENSE).
