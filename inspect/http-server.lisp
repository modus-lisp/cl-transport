;;;; http-server.lisp -- cl-transport/http-server on real loopback sockets, SBCL or modus.
;;;;
;;;;   sbcl --script inspect/http-server.lisp
;;;;   modus --script inspect/http-server.lisp
;;;;
;;;; Two clients: this file's own (raw bytes through cl-transport.sockets, so a check can
;;;; see exactly what went over the wire), and -- the reference check -- clients that are
;;;; not ours: Python's http.client and curl, run as programs.  Where the Lisp cannot run
;;;; a program (a modus image without a process layer) those arms say SKIPPED, and the
;;;; count says how many ran.  Everything is 127.0.0.1 on an ephemeral port, and the last
;;;; check is that the port no longer accepts.

(require :asdf)
(push (make-pathname :name nil :type nil
                     :defaults (merge-pathnames "../" (make-pathname :name nil :type nil :defaults *load-truename*)))
      asdf:*central-registry*)
(handler-bind ((warning #'muffle-warning))
  (let ((*standard-output* (make-broadcast-stream))) (asdf:load-system "cl-transport/http-server")))

(defpackage #:http-server-test
  (:use #:cl)
  (:local-nicknames (#:http #:cl-transport.http-server) (#:sock #:cl-transport.sockets)))
(in-package #:http-server-test)

(defvar *pass* 0) (defvar *fail* 0) (defvar *skip* 0)
(defun ok (name got &optional detail)
  (if got (progn (incf *pass*) (format t "  [pass] ~a~@[ — ~a~]~%" name detail))
      (progn (incf *fail*) (format t "  [FAIL] ~a~@[ — ~a~]~%" name detail)))
  (finish-output) got)
(defun skip (name why) (incf *skip*) (format t "  [skip] ~a — ~a~%" name why) (finish-output))
(defun head (s) (format t "~%== ~a ==~%" s) (finish-output))

(defun utf8 (s) (sb-ext:string-to-octets s :external-format :utf-8))
(defun text (v) (sb-ext:octets-to-string (coerce v '(simple-array (unsigned-byte 8) (*))) :external-format :utf-8))

;;; --- a client of our own: bytes in, every byte back until the server closes ------------

(defun raw-exchange (port request-octets &key (timeout-ms 5000))
  (let ((ts (sock:tcp-connect "127.0.0.1" port)))
    (unwind-protect
         (progn
           (sock:tcp-write ts request-octets)
           (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0))
                 (deadline (+ (get-internal-real-time)
                              (round (* timeout-ms internal-time-units-per-second) 1000))))
             (loop
               (multiple-value-bind (bytes status) (sock:tcp-read-exactly ts 1 deadline)
                 (loop for b across bytes do (vector-push-extend b out))
                 (unless (eq status :ok) (return)))
               (multiple-value-bind (more eof) (sock:tcp-read-available ts)
                 (loop for b across more do (vector-push-extend b out))
                 (when eof (return))))
             (coerce out '(simple-array (unsigned-byte 8) (*)))))
      (sock:tcp-close ts))))

(defun parse-response (octets)
  "(values status headers-alist body-octets)."
  (let* ((sep (search #(13 10 13 10) octets))
         (head (map 'string #'code-char (subseq octets 0 (or sep (length octets)))))
         (lines (loop with start = 0 for p = (search (coerce '(#\Return #\Newline) 'string) head :start2 start)
                      collect (subseq head start p) while p do (setf start (+ p 2))))
         (status (parse-integer (first lines) :start 9 :end 12))
         (headers (loop for l in (rest lines) for c = (position #\: l)
                        when c collect (cons (string-downcase (subseq l 0 c)) (string-trim " " (subseq l (1+ c)))))))
    (values status headers (if sep (subseq octets (+ sep 4)) #()))))

(defun get-req (port path &key (method "GET") headers body)
  (let* ((body (and body (if (stringp body) (utf8 body) body)))
         (head (format nil "~a ~a HTTP/1.1~c~cHost: 127.0.0.1~c~c~{~a~c~c~}~@[Content-Length: ~d~c~c~]~c~c"
                       method path #\Return #\Newline #\Return #\Newline
                       (loop for h in headers append (list h #\Return #\Newline))
                       (and body (length body)) #\Return #\Newline #\Return #\Newline)))
    (parse-response (raw-exchange port (concatenate '(vector (unsigned-byte 8)) (utf8 head) (or body #()))))))

(defun hdr (name headers) (cdr (assoc name headers :test #'string=)))

;;; --- the server under test ------------------------------------------------------------

(defvar *root*
  (let ((d (merge-pathnames (format nil "http-server-test-~d/" (random 1000000 (make-random-state t)))
                            (or (ignore-errors (pathname (concatenate 'string (string-right-trim "/" (sb-ext:posix-getenv "TMPDIR")) "/")))
                                #p"/tmp/"))))
    (ensure-directories-exist d)
    d))

(defun write-file (rel bytes)
  (let ((p (merge-pathnames rel *root*)))
    (ensure-directories-exist p)
    (with-open-file (o p :direction :output :element-type '(unsigned-byte 8) :if-exists :supersede)
      (write-sequence bytes o))
    p))

(write-file "index.html" (utf8 "<h1>index</h1>"))
(write-file "app.js" (utf8 "console.log(1)"))
(write-file "sub/page.txt" (utf8 "nested"))
(write-file ".secret" (utf8 "no"))
(write-file "big.bin" (let ((v (make-array 200000 :element-type '(unsigned-byte 8))))
                        (dotimes (i (length v) v) (setf (aref v i) (mod (* i 7) 251)))))
;; only the .gz of this one: served gzip-encoded under the plain name (bytes are opaque here)
(write-file "packed.css.gz" (coerce #(31 139 8 0 1 2 3) '(vector (unsigned-byte 8))))

(defvar *server*
  (http:start-server
   :name "test" :log nil
   :routes
   `(("GET" "/hello" ,(lambda (r) (declare (ignore r)) "héllo, wörld"))
     ("POST" "/echo" ,(lambda (r)
                        (setf (http:reply-content-type r) (or (http:request-header r "content-type") "application/octet-stream"))
                        (http:request-body r)))
     ("GET" "/q" ,(lambda (r)
                    (setf (http:reply-content-type r) "text/plain")
                    (format nil "~s" (http:query-params r))))
     ("GET" "/header" ,(lambda (r)
                         (http:set-reply-header r "X-Seen" (or (http:request-header r "X-Probe") "none"))
                         "ok"))
     ("GET" "/sse" ,(lambda (r)
                      (http:start-event-stream r)
                      (dotimes (i 3) (http:send-event r (format nil "{\"n\":~d}" i)))
                      (http:send-event r "two
lines" :event "multi")
                      (http:send-event r "[DONE]")))
     ("GET" "/boom" ,(lambda (r) (declare (ignore r)) (error "deliberate")))
     ("GET" "/teapot" ,(lambda (r) (declare (ignore r)) (error 'http:http-error :status 418 :message "short and stout")))
     ("GET" "/status" ,(lambda (r) (setf (http:reply-status r) 201) "made"))
     ("GET" "/prefix/*" ,(lambda (r) (http:request-path r)))
     (:any "/any" ,(lambda (r) (http:request-method r)))
     ("GET" "/peer" ,(lambda (r) (format nil "~a" (http:request-peer-host r))))
     ("GET" "/raw" ,(lambda (r)
                      ;; a handler that owns its bytes: WRITE-RESPONSE on the stream, and says so
                      (setf (http:request-responded-p r) t)
                      (http:write-response (http:request-stream r) "202 Accepted" "by hand"))))
   :static `(("/static/" ,*root*))
   :handler (lambda (r) (when (string= (http:request-path r) "/fallback") "fell back"))))

(defvar *port* (http:server-port *server*))
(format t "server on ~a~%" (http:server-url *server*))

(head "requests and responses, our client")
(multiple-value-bind (st h b) (get-req *port* "/hello")
  (ok "GET 200" (= st 200))
  (ok "body is UTF-8" (string= (text b) "héllo, wörld"))
  (ok "Content-Length is the byte count" (equal (hdr "content-length" h) (princ-to-string (length (utf8 "héllo, wörld")))))
  (ok "default type is html, as hunchentoot's" (equal (hdr "content-type" h) "text/html; charset=utf-8"))
  (ok "Connection: close" (equal (hdr "connection" h) "close")))
(multiple-value-bind (st h b) (get-req *port* "/echo" :method "POST" :body "{\"a\":[1,2]}"
                                                    :headers '("Content-Type: application/json"))
  (ok "POST echo" (and (= st 200) (string= (text b) "{\"a\":[1,2]}")))
  (ok "reply type set by the handler" (equal (hdr "content-type" h) "application/json")))
(multiple-value-bind (st h b) (get-req *port* "/q?rate=0.25&name=a%20b+c&flag&u=%C3%A9")
  (declare (ignore h))
  (ok "query decoded" (and (= st 200) (equal (read-from-string (text b))
                                             '(("rate" . "0.25") ("name" . "a b c") ("flag" . "") ("u" . "é"))))
      (text b)))
(multiple-value-bind (st h b) (get-req *port* "/header" :headers '("x-probe: 42"))
  (declare (ignore b))
  (ok "request header, any case; reply header sent" (and (= st 200) (equal (hdr "x-seen" h) "42"))))
(ok "a handler error is a 500" (= 500 (get-req *port* "/boom")))
(multiple-value-bind (st h b) (get-req *port* "/teapot")
  (declare (ignore h))
  (ok "HTTP-ERROR is its status" (and (= st 418) (search "stout" (text b)))))
(ok "REPLY-STATUS" (= 201 (get-req *port* "/status")))
(ok "unrouted is a 404" (= 404 (get-req *port* "/nowhere")))
(ok "POST to a GET route is a 404" (= 404 (get-req *port* "/hello" :method "POST" :body "x")))
(ok "a prefix route" (string= "/prefix/a/b" (text (nth-value 2 (get-req *port* "/prefix/a/b")))))
(ok ":ANY takes every method" (string= "PUT" (text (nth-value 2 (get-req *port* "/any" :method "PUT" :body "")))))
(ok "the fallback handler" (string= "fell back" (text (nth-value 2 (get-req *port* "/fallback")))))
(multiple-value-bind (st h b) (get-req *port* "/raw")
  (declare (ignore h))
  (ok "a handler that writes its own response, nothing added after" (and (= st 202) (string= (text b) "by hand"))))
(ok "the peer is loopback" (string= "127.0.0.1" (text (nth-value 2 (get-req *port* "/peer")))))
(multiple-value-bind (st h b) (get-req *port* "/hello" :method "HEAD")
  (ok "HEAD: headers, no body" (and (= st 200) (equal (hdr "content-length" h) "14") (zerop (length b)))))
(ok "a request line that is not one is a 400"
    (= 400 (parse-response (raw-exchange *port* (utf8 (format nil "garbage~c~c~c~c" #\Return #\Newline #\Return #\Newline))))))
(ok "a client that sends nothing and goes is no error"
    (zerop (length (raw-exchange *port* (make-array 0 :element-type '(unsigned-byte 8))))))

(head "bodies: chunked, 100-continue, large")
(let* ((req (utf8 (format nil "POST /echo HTTP/1.1~c~cTransfer-Encoding: chunked~c~c~c~c5~c~chello~c~c7;ext=1~c~c, world~c~c0~c~c~c~c"
                          #\Return #\Newline #\Return #\Newline #\Return #\Newline #\Return #\Newline #\Return #\Newline
                          #\Return #\Newline #\Return #\Newline #\Return #\Newline #\Return #\Newline #\Return #\Newline))))
  (multiple-value-bind (st h b) (parse-response (raw-exchange *port* req))
    (declare (ignore h))
    (ok "a chunked body" (and (= st 200) (string= (text b) "hello, world")) (text b))))
(let ((resp (raw-exchange *port* (utf8 (format nil "POST /echo HTTP/1.1~c~cContent-Length: 3~c~cExpect: 100-continue~c~c~c~cabc"
                                               #\Return #\Newline #\Return #\Newline #\Return #\Newline #\Return #\Newline)))))
  (ok "Expect: 100-continue is answered first"
      (and (eql 0 (search (utf8 (format nil "HTTP/1.1 100 Continue~c~c~c~c" #\Return #\Newline #\Return #\Newline)) resp))
           (search (utf8 "200 OK") resp)
           (string= "abc" (text (nth-value 2 (parse-response (subseq resp 25))))))))
(let ((big (make-array 300000 :element-type '(unsigned-byte 8))))
  (dotimes (i (length big)) (setf (aref big i) (mod (* i 13) 256)))
  (ok "a 300 KB body both ways" (equalp big (nth-value 2 (get-req *port* "/echo" :method "POST" :body big)))))

(head "server-sent events")
(multiple-value-bind (st h b) (get-req *port* "/sse")
  (ok "event-stream type" (and (= st 200) (equal (hdr "content-type" h) "text/event-stream")))
  (ok "no-cache" (equal (hdr "cache-control" h) "no-cache"))
  (ok "the events, in order, a multi-line one split"
      (string= (text b) (format nil "data: {\"n\":0}~%~%data: {\"n\":1}~%~%data: {\"n\":2}~%~%event: multi~%data: two~%data: lines~%~%data: [DONE]~%~%"))
      (prin1-to-string (text b))))

(head "static files")
(multiple-value-bind (st h b) (get-req *port* "/static/app.js")
  (ok "a file, typed by extension" (and (= st 200) (string= (text b) "console.log(1)")
                                        (equal (hdr "content-type" h) "text/javascript; charset=utf-8"))))
(ok "the directory's index" (string= "<h1>index</h1>" (text (nth-value 2 (get-req *port* "/static/")))))
(ok "a nested file" (string= "nested" (text (nth-value 2 (get-req *port* "/static/sub/page.txt")))))
(multiple-value-bind (st h b) (get-req *port* "/static/packed.css")
  (ok "FILE.gz stands in, Content-Encoding gzip"
      (and (= st 200) (equal (hdr "content-encoding" h) "gzip") (equal (hdr "content-type" h) "text/css; charset=utf-8")
           (= 7 (length b)))))
(ok "200 KB file streamed whole"
    (let ((b (nth-value 2 (get-req *port* "/static/big.bin"))))
      (and (= 200000 (length b)) (= (aref b 199999) (mod (* 199999 7) 251)))))
(ok "no dot files" (= 404 (get-req *port* "/static/.secret")))
(ok "no .." (= 404 (get-req *port* "/static/../http-server.lisp")))
(ok "no encoded .." (= 404 (get-req *port* "/static/%2e%2e/%2e%2e/etc/passwd")))
(ok "no wildcards" (= 404 (get-req *port* "/static/*.js")))

(head "concurrency")
;; each client thread RETURNS its answer (JOIN-THREAD's value) rather than storing it into
;; a shared array: on modus a thread may not store its objects into another's memory
(defun fetch (port path) (text (nth-value 2 (get-req port path))))
(let* ((n 6)
       (threads (loop for i below n
                      collect (sb-thread:make-thread #'fetch :arguments (list *port* (format nil "/prefix/~d" i)))))
       (results (mapcar (lambda (th) (sb-thread:join-thread th :default nil)) threads)))
  (ok "six clients at once, each its own answer"
      (equal results (loop for i below n collect (format nil "/prefix/~d" i))) (format nil "~s" results)))

;;; --- the reference check: clients that are not ours ------------------------------------

(defun run (program args)
  "Output of PROGRAM, a string, or :NONE if this Lisp cannot run programs."
  (handler-case
      (with-output-to-string (o)
        (sb-ext:run-program program args :output o :error nil :search t :wait t))
    (error () :none)))

(head "reference: Python http.client")
(let* ((script (format nil "
import http.client, json, sys
port = ~d
out = {}
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
c.request('GET', '/hello'); r = c.getresponse(); out['hello'] = [r.status, r.getheader('Content-Type'), r.read().decode('utf-8')]
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
body = bytes((i * 31) % 256 for i in range(100000))
c.request('POST', '/echo', body=body, headers={'Content-Type': 'application/sdp'})
r = c.getresponse(); got = r.read(); out['echo'] = [r.status, r.getheader('Content-Type'), got == body, len(got)]
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
c.request('GET', '/q?a=1&b=%E2%82%AC'); r = c.getresponse(); out['q'] = [r.status, r.read().decode('utf-8')]
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
c.request('GET', '/sse'); r = c.getresponse()
events = [l.decode() for l in r.read().split(b'\\n') if l.startswith(b'data: ')]
out['sse'] = [r.status, r.getheader('Content-Type'), events]
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
c.request('GET', '/static/big.bin'); r = c.getresponse(); b = r.read()
out['static'] = [r.status, len(b), all(b[i] == (i * 7) % 251 for i in range(len(b)))]
c = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
c.request('GET', '/nope'); r = c.getresponse(); r.read(); out['404'] = r.status
print(json.dumps(out))
" *port*))
       (got (run "python3" (list "-I" "-c" script))))
  (if (or (eq got :none) (zerop (length got)))
      (skip "Python http.client" (if (eq got :none) "this Lisp cannot run programs" "python3 printed nothing"))
      (progn
        (ok "python: GET, UTF-8 body" (search "\"hello\": [200, \"text/html; charset=utf-8\", \"h\\u00e9llo, w\\u00f6rld\"]" got) got)
        (ok "python: 100 KB POST echoed exactly" (search "\"echo\": [200, \"application/sdp\", true, 100000]" got))
        (ok "python: query decoded" (search "\\\"b\\\" . \\\"\\u20ac\\\"" got))
        (ok "python: SSE events" (search "[\"data: {\\\"n\\\":0}\", \"data: {\\\"n\\\":1}\", \"data: {\\\"n\\\":2}\", \"data: two\", \"data: lines\", \"data: [DONE]\"]" got))
        (ok "python: static 200 KB" (search "\"static\": [200, 200000, true]" got))
        (ok "python: 404" (search "\"404\": 404" got)))))

(head "reference: curl")
(let ((got (run "curl" (list "-sS" "-o" "-" "-w" "|%{http_code}|%{content_type}"
                             "-H" "Expect: 100-continue" "-H" "Content-Type: text/plain"
                             "--data-binary" "curl sent this" (format nil "http://127.0.0.1:~d/echo" *port*)))))
  (if (or (eq got :none) (zerop (length got)))
      (skip "curl" (if (eq got :none) "this Lisp cannot run programs" "curl printed nothing"))
      (progn
        (ok "curl: POST with Expect: 100-continue" (string= got "curl sent this|200|text/plain") got)
        (let ((c2 (run "curl" (list "-sS" "-o" "-" "-w" "|%{http_code}" "-H" "Transfer-Encoding: chunked"
                                    "--data-binary" "chunked by curl" (format nil "http://127.0.0.1:~d/echo" *port*)))))
          (ok "curl: chunked upload" (string= c2 "chunked by curl|200") c2))
        (let ((c3 (run "curl" (list "-sS" "-I" (format nil "http://127.0.0.1:~d/static/index.html" *port*)))))
          (ok "curl: HEAD on a static file" (and (search "200 OK" c3) (search "Content-Length: 14" c3)) c3)))))

(head "stopping")
(ok "STOP-SERVER says it was running" (http:stop-server *server*))
(ok "not running after" (not (http:server-running-p *server*)))
(ok "the port no longer accepts"
    (handler-case (progn (sock:tcp-close (sock:tcp-connect "127.0.0.1" *port* :timeout-secs 2)) nil)
      (error () t)))
;; an event stream still open is closed by STOP-SERVER rather than left holding a thread
(let* ((gate (sb-thread:make-semaphore))
       (s (http:start-server :log nil
                             :routes `(("GET" "/forever" ,(lambda (r) (http:start-event-stream r)
                                                            (sb-thread:signal-semaphore gate)
                                                            (loop (http:send-event r "tick") (sleep 0.05)))))))
       (port (http:server-port s))
       (client (sock:tcp-connect "127.0.0.1" port)))
  (sock:tcp-write client (utf8 (format nil "GET /forever HTTP/1.1~c~c~c~c" #\Return #\Newline #\Return #\Newline)))
  (sb-thread:wait-on-semaphore gate :timeout 5)
  (let ((t0 (get-internal-real-time)))
    (http:stop-server s :timeout 3)
    (ok "STOP-SERVER ends a live event stream promptly"
        (< (- (get-internal-real-time) t0) (* 3 internal-time-units-per-second))))
  (sock:tcp-close client)
  (ok "…and its port is closed too"
      (handler-case (progn (sock:tcp-close (sock:tcp-connect "127.0.0.1" port :timeout-secs 2)) nil)
        (error () t))))

(format t "~%~d passed, ~d failed, ~d skipped~%" *pass* *fail* *skip*)
(finish-output)
(sb-ext:exit :code (if (zerop *fail*) 0 1))
