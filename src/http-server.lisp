;;;; src/http-server.lisp -- a thin HTTP/1.1 server on cl-transport.sockets.
;;;;
;;;; What the org's servers actually ask of HTTP, and no more: a JSON-RPC endpoint, an SDP
;;;; offer/answer POST, an OpenAI-compatible API with server-sent events, and a directory
;;;; of static files (noVNC, a web UI).  It grew out of illatio's server.lisp, whose
;;;; request parsing, responses, SSE and static files are the generic part lifted here;
;;;; the routes table is per server rather than one global, so two servers in one image
;;;; (a gateway and a node) do not overwrite each other's -- hunchentoot's *DISPATCH-TABLE*
;;;; did exactly that.
;;;;
;;;;   (start-server :host "127.0.0.1" :port 0 :routes `(("GET" "/health" ,#'health)))
;;;;     -> SERVER;  (server-port s) is the port bound;  (stop-server s) stops it.
;;;;
;;;; ONE REQUEST PER CONNECTION.  Every response says Connection: close and the socket is
;;;; closed after it, so there is no keep-alive state to get wrong and a handler may write
;;;; the connection to its end (an event stream) without telling anyone.  Bodies come in
;;;; by Content-Length or chunked; `Expect: 100-continue' is answered (curl sends it for
;;;; any POST over 1 KB).  Responses go out by Content-Length, or as an event stream.
;;;;
;;;; A HANDLER takes the REQUEST and may either RESPOND itself (RESPOND, RESPOND-FILE,
;;;; START-EVENT-STREAM + SEND-EVENT, or write REQUEST-STREAM by hand after WRITE-HEAD) or
;;;; return the body -- a string (sent UTF-8) or an octet vector -- with REPLY-STATUS and
;;;; REPLY-CONTENT-TYPE (default text/html; charset=utf-8, as hunchentoot's) saying the
;;;; rest.  An HTTP-ERROR signalled from a handler becomes that status; any other error a
;;;; 500, unless the response had already started.
;;;;
;;;; Each connection runs on its own thread (:CONCURRENCY :THREAD), or on the accepting
;;;; thread itself (:SERIAL) where threads are scarce.  Loopback by default: binding
;;;; another address is a thing to ask for.  STOP-SERVER closes the listener and every
;;;; connection still open before it returns, so nothing is left listening.
;;;;
;;;; UTF-8 is SB-EXT:STRING-TO-OCTETS / OCTETS-TO-STRING: SBCL's own, and modus provides
;;;; both (net/sb-sys-shim).  The org's UTF-8 codec is moving to natrium; when it lands,
;;;; %UTF8 and %UTF8-STRING are the two places to change.

(defpackage #:cl-transport.http-server
  (:use #:cl)
  (:local-nicknames (#:sock #:cl-transport.sockets))
  (:export
   ;; the server
   #:server #:start-server #:stop-server #:server-port #:server-host #:server-url
   #:server-running-p #:server-wait #:add-route #:remove-route #:add-static
   ;; a request
   #:request #:*request* #:request-method #:request-path #:request-query #:request-target
   #:request-version #:request-headers #:request-header #:request-body #:request-body-string
   #:query-params #:query-param #:request-peer-host #:request-peer-port #:request-stream
   #:request-server #:request-responded-p
   ;; its reply
   #:reply-status #:reply-content-type #:reply-headers #:set-reply-header
   #:respond #:respond-file #:redirect #:start-event-stream #:send-event
   #:http-error #:http-error-status
   ;; on a bare stream, for code that owns its connection
   #:read-request #:write-head #:write-response #:status-line
   ;; pieces
   #:url-decode #:parse-query #:content-type-for #:static-file #:*content-types*))

(in-package #:cl-transport.http-server)

;;; --- bytes ----------------------------------------------------------------------------

(defun %utf8 (string) (sb-ext:string-to-octets string :external-format :utf-8))
(defun %utf8-string (octets &key (start 0) end)
  (sb-ext:octets-to-string (coerce octets '(simple-array (unsigned-byte 8) (*)))
                           :external-format :utf-8 :start start :end end))
(defun %octets (n) (make-array n :element-type '(unsigned-byte 8)))
(defun %crlf (s) (write-byte 13 s) (write-byte 10 s))

(defun %write-ascii (s string)
  "STRING's characters as bytes (header text: ASCII, Latin-1 at most)."
  (loop for c across string do (write-byte (logand (char-code c) 255) s)))

;;; --- conditions ------------------------------------------------------------------------

(define-condition http-error (error)
  ((status :initarg :status :initform 400 :reader http-error-status)
   (message :initarg :message :initform nil :reader http-error-message))
  (:report (lambda (c s) (format s "HTTP ~a~@[: ~a~]" (http-error-status c) (http-error-message c))))
  (:documentation "Signal from a handler to answer with STATUS and MESSAGE (text/plain)."))

;;; --- status lines ----------------------------------------------------------------------

(defparameter +reasons+
  '((100 . "Continue") (200 . "OK") (201 . "Created") (202 . "Accepted") (204 . "No Content")
    (206 . "Partial Content") (301 . "Moved Permanently") (302 . "Found") (303 . "See Other")
    (304 . "Not Modified") (307 . "Temporary Redirect") (308 . "Permanent Redirect")
    (400 . "Bad Request") (401 . "Unauthorized") (403 . "Forbidden") (404 . "Not Found")
    (405 . "Method Not Allowed") (408 . "Request Timeout") (409 . "Conflict")
    (411 . "Length Required") (413 . "Content Too Large") (414 . "URI Too Long")
    (415 . "Unsupported Media Type") (429 . "Too Many Requests") (431 . "Request Header Fields Too Large")
    (500 . "Internal Server Error") (501 . "Not Implemented") (502 . "Bad Gateway")
    (503 . "Service Unavailable") (504 . "Gateway Timeout")))

(defun status-line (status)
  "\"200 OK\" for 200; a string STATUS (\"200 OK\") as it is."
  (if (stringp status)
      status
      (format nil "~d ~a" status (or (cdr (assoc status +reasons+)) "Status"))))

(defun %status-code (status)
  (if (integerp status) status (or (parse-integer status :junk-allowed t) 500)))

;;; --- reading a request -----------------------------------------------------------------

(defconstant +max-line+ 16384 "The longest request or header line accepted, bytes.")
(defconstant +max-headers+ 200)

(defun %read-line (s)
  "One CRLF- (or LF-) terminated line from byte stream S, as a string of its bytes
   (Latin-1: header bytes are not text until a header says what they are).  NIL at EOF
   before any byte."
  (let ((out (make-array 64 :element-type 'character :adjustable t :fill-pointer 0)))
    (loop for b = (read-byte s nil)
          do (cond ((null b) (return (and (plusp (length out)) (coerce out 'simple-string))))
                   ((= b 10) (return (string-right-trim '(#\Return) (coerce out 'simple-string))))
                   ((>= (length out) +max-line+) (error 'http-error :status 431 :message "line too long"))
                   (t (vector-push-extend (code-char b) out))))))

(defun %split (string char)
  (loop with start = 0 for pos = (position char string :start start)
        collect (subseq string start pos)
        while pos do (setf start (1+ pos))))

(defun %hex-digit (c) (digit-char-p c 16))

(defun url-decode (string &key (plus-is-space t))
  "Percent-decode STRING (UTF-8), \"+\" a space when PLUS-IS-SPACE (a query string's form
   encoding).  A malformed escape is kept as written."
  (if (not (or (find #\% string) (and plus-is-space (find #\+ string))))
      string
      (let ((bytes (make-array (length string) :element-type '(unsigned-byte 8) :fill-pointer 0)))
        (loop with i = 0 while (< i (length string))
              do (let ((c (char string i)))
                   (cond ((and (char= c #\%) (< (+ i 2) (length string))
                               (%hex-digit (char string (+ i 1))) (%hex-digit (char string (+ i 2))))
                          (vector-push (+ (* 16 (%hex-digit (char string (+ i 1))))
                                          (%hex-digit (char string (+ i 2))))
                                       bytes)
                          (incf i 3))
                         ((and plus-is-space (char= c #\+)) (vector-push 32 bytes) (incf i))
                         (t (loop for b across (%utf8 (string c)) do (vector-push-extend b bytes))
                            (incf i)))))
        (handler-case (%utf8-string (coerce bytes '(simple-array (unsigned-byte 8) (*))))
          (error () string)))))

(defun parse-query (query)
  "QUERY (\"a=1&b=x%20y\") as an alist ((\"a\" . \"1\") (\"b\" . \"x y\")), in order.  A key
   with no = has the value \"\"."
  (when (and query (plusp (length query)))
    (loop for part in (%split query #\&)
          when (plusp (length part))
            collect (let ((eq (position #\= part)))
                      (cons (url-decode (subseq part 0 eq))
                            (if eq (url-decode (subseq part (1+ eq))) ""))))))

(defstruct (request (:constructor %make-request))
  method target path query version headers body stream peer-host peer-port server
  (query-params :unparsed)
  ;; the reply, when the handler leaves it to us
  (status 200) (content-type "text/html; charset=utf-8") (out-headers '())
  (responded nil))

(defvar *request* nil "The request being handled, on the thread handling it.")

(setf (documentation 'request-method 'function) "\"GET\", \"POST\" ... as sent (upper case).")
(setf (documentation 'request-path 'function) "The path, percent-decoded, without the query.")
(setf (documentation 'request-query 'function) "The raw query string after ?, or NIL.")
(setf (documentation 'request-body 'function) "The body, octets (empty when none).")
(setf (documentation 'request-headers 'function) "((name . value) ...), names lower case.")

(defun request-header (request name)
  "The value of header NAME (any case), or NIL.  Repeated headers are joined by \", \"."
  (cdr (assoc name (request-headers request) :test #'string-equal)))

(defun request-body-string (request)
  "The body as text: UTF-8."
  (%utf8-string (request-body request)))

(defun query-params (request)
  "The query string's parameters, an alist (PARSE-QUERY's)."
  (when (eq (request-query-params request) :unparsed)
    (setf (request-query-params request) (parse-query (request-query request))))
  (request-query-params request))

(defun query-param (request name)
  "Query parameter NAME's value, decoded, or NIL."
  (cdr (assoc name (query-params request) :test #'string=)))

(defun request-responded-p (request)
  "Whether REQUEST's response has been (or is being) sent."
  (request-responded request))
(defun (setf request-responded-p) (value request)
  "Set T when a handler writes its response to REQUEST-STREAM itself (WRITE-HEAD,
   WRITE-RESPONSE), so the server adds nothing after it."
  (setf (request-responded request) value))

(defun %read-chunked (s max-body)
  (let ((out (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (loop
      (let* ((line (or (%read-line s) (error 'http-error :status 400 :message "chunked body cut short")))
             (n (or (parse-integer line :end (position #\; line) :radix 16 :junk-allowed t)
                    (error 'http-error :status 400 :message "bad chunk size"))))
        (when (zerop n)
          (loop for l = (%read-line s) while (and l (plusp (length l))))   ; trailers
          (return (coerce out '(simple-array (unsigned-byte 8) (*)))))
        (when (> (+ (length out) n) max-body) (error 'http-error :status 413))
        (let ((chunk (%octets n)))
          (unless (= (read-sequence chunk s) n)
            (error 'http-error :status 400 :message "chunked body cut short"))
          (loop for b across chunk do (vector-push-extend b out))
          (%read-line s))))))

(defun read-request (s &key (max-body (* 64 1024 1024)) (continue t))
  "The request on byte stream S, as a REQUEST (its STREAM is S), or NIL when the peer
   closed before sending one.  Signals HTTP-ERROR for a malformed one.  CONTINUE: answer
   `Expect: 100-continue' before reading the body."
  (let ((line (loop for l = (%read-line s)
                    while (and l (zerop (length l)))      ; RFC 9112: ignore leading blank lines
                    finally (return l))))
    (when line
      (let* ((parts (remove "" (%split line #\Space) :test #'string=))
             (method (first parts)) (target (second parts))
             (version (or (third parts) "HTTP/1.0")))
        (unless (and method target) (error 'http-error :status 400 :message "bad request line"))
        (let* ((headers
                 (loop for h = (%read-line s)
                       for n from 0
                       while (and h (plusp (length h)))
                       when (> n +max-headers+) do (error 'http-error :status 431)
                       when (position #\: h)
                         collect (let ((c (position #\: h)))
                                   (cons (string-downcase (string-trim " " (subseq h 0 c)))
                                         (string-trim '(#\Space #\Tab) (subseq h (1+ c)))))))
               (headers (%merge-headers headers))
               (q (position #\? target))
               (req (%make-request :method (string-upcase method) :target target
                                   :path (url-decode (subseq target 0 q) :plus-is-space nil)
                                   :query (and q (subseq target (1+ q)))
                                   :version version :headers headers :stream s)))
          (flet ((h (name) (cdr (assoc name headers :test #'string=))))
            (when (and continue (h "expect") (string-equal (h "expect") "100-continue"))
              (%write-ascii s "HTTP/1.1 100 Continue") (%crlf s) (%crlf s) (finish-output s))
            (setf (request-body req)
                  (cond ((and (h "transfer-encoding") (search "chunked" (string-downcase (h "transfer-encoding"))))
                         (%read-chunked s max-body))
                        (t (let ((n (if (h "content-length")
                                        (or (parse-integer (h "content-length") :junk-allowed t)
                                            (error 'http-error :status 400 :message "bad Content-Length"))
                                        0)))
                             (when (minusp n) (error 'http-error :status 400 :message "bad Content-Length"))
                             (when (> n max-body) (error 'http-error :status 413))
                             (let ((body (%octets n)))
                               (unless (= (read-sequence body s) n)
                                 (error 'http-error :status 400 :message "body cut short"))
                               body))))))
          req)))))

(defun %merge-headers (headers)
  "Repeated headers joined with \", \" (RFC 9110 5.3), first occurrence's position."
  (let ((out '()))
    (dolist (h headers (nreverse out))
      (let ((have (assoc (car h) out :test #'string=)))
        (if have
            (setf (cdr have) (concatenate 'string (cdr have) ", " (cdr h)))
            (push (cons (car h) (cdr h)) out))))))

;;; --- writing a response ----------------------------------------------------------------

(defun write-head (s status &key content-type content-length headers (close t))
  "Write a response's status line and headers to byte stream S, and the blank line.
   HEADERS: ((name . value) ...).  The body, if any, is the caller's to write after."
  (%write-ascii s (format nil "HTTP/1.1 ~a" (status-line status))) (%crlf s)
  (when content-type (%write-ascii s (format nil "Content-Type: ~a" content-type)) (%crlf s))
  (when content-length (%write-ascii s (format nil "Content-Length: ~d" content-length)) (%crlf s))
  (loop for (name . value) in headers
        do (%write-ascii s (format nil "~a: ~a" name value)) (%crlf s))
  (when close (%write-ascii s "Connection: close") (%crlf s))
  (%crlf s))

(defun %body-octets (body)
  (etypecase body
    (null (%octets 0))
    (string (%utf8 body))
    ((vector (unsigned-byte 8)) body)
    (vector (coerce body '(vector (unsigned-byte 8))))))

(defun write-response (s status body &key (content-type "text/plain; charset=utf-8") headers head-only)
  "A whole response on byte stream S: STATUS (200, or \"200 OK\"), BODY (a string, sent
   UTF-8, or octets), sent and flushed.  HEAD-ONLY: the headers without the body."
  (let ((octets (%body-octets body)))
    (write-head s status :content-type content-type :content-length (length octets) :headers headers)
    (unless head-only (write-sequence octets s))
    (finish-output s)
    t))

;;; --- replying to a request -------------------------------------------------------------

(defun reply-status (request) (request-status request))
(defun (setf reply-status) (v request) (setf (request-status request) v))
(defun reply-content-type (request) (request-content-type request))
(defun (setf reply-content-type) (v request) (setf (request-content-type request) v))
(defun reply-headers (request) (request-out-headers request))

(defun set-reply-header (request name value)
  "Send header NAME: VALUE with the reply the handler returns (or RESPOND's)."
  (setf (request-out-headers request)
        (append (remove name (request-out-headers request) :key #'car :test #'string-equal)
                (list (cons name value))))
  value)

(defun %claim (request)
  (when (request-responded request)
    (error "a response to ~a ~a was already sent" (request-method request) (request-path request)))
  (setf (request-responded request) t))

(defun respond (request body &key (status (request-status request))
                                   (content-type (request-content-type request)) headers)
  "Answer REQUEST: BODY a string (UTF-8) or octets.  HEADERS add to SET-REPLY-HEADER's."
  (%claim request)
  (write-response (request-stream request) status body
                  :content-type content-type
                  :headers (append (request-out-headers request) headers)
                  :head-only (string= (request-method request) "HEAD")))

(defun redirect (request location &key (status 302))
  (respond request "" :status status :content-type nil :headers (list (cons "Location" location))))

(defun start-event-stream (request &key headers)
  "Begin a text/event-stream reply (server-sent events); then SEND-EVENT.  The stream ends
   when the handler returns (the connection closes)."
  (%claim request)
  (let ((s (request-stream request)))
    (write-head s 200 :content-type "text/event-stream"
                      :headers (append '(("Cache-Control" . "no-cache"))
                                       (request-out-headers request) headers))
    (finish-output s)
    t))

(defun send-event (request data &key event id)
  "One server-sent event: DATA a string (each of its lines a data: line), sent at once.
   REQUEST may also be a bare byte stream already past its headers."
  (let ((s (if (request-p request) (request-stream request) request))
        (text (with-output-to-string (o)
                (when id (format o "id: ~a~%" id))
                (when event (format o "event: ~a~%" event))
                (dolist (line (%split data #\Newline))
                  (format o "data: ~a~%" (string-right-trim '(#\Return) line)))
                (terpri o))))
    (write-sequence (%utf8 text) s)
    (finish-output s)
    t))

;;; --- static files -----------------------------------------------------------------------

(defparameter *content-types*
  '(("html" . "text/html; charset=utf-8") ("htm" . "text/html; charset=utf-8")
    ("js" . "text/javascript; charset=utf-8") ("mjs" . "text/javascript; charset=utf-8")
    ("css" . "text/css; charset=utf-8") ("json" . "application/json") ("map" . "application/json")
    ("svg" . "image/svg+xml") ("png" . "image/png") ("jpg" . "image/jpeg") ("jpeg" . "image/jpeg")
    ("gif" . "image/gif") ("webp" . "image/webp") ("ico" . "image/x-icon")
    ("txt" . "text/plain; charset=utf-8") ("md" . "text/plain; charset=utf-8")
    ("xml" . "application/xml") ("pdf" . "application/pdf")
    ("woff" . "font/woff") ("woff2" . "font/woff2") ("ttf" . "font/ttf") ("otf" . "font/otf")
    ("wasm" . "application/wasm") ("mp3" . "audio/mpeg") ("ogg" . "audio/ogg")
    ("wav" . "audio/wav") ("mp4" . "video/mp4") ("webm" . "video/webm"))
  "Extension (lower case) -> Content-Type, for static files.")

(defun content-type-for (name)
  "The Content-Type for file NAME by its extension; application/octet-stream if unknown."
  (let ((dot (position #\. name :from-end t)))
    (or (and dot (cdr (assoc (string-downcase (subseq name (1+ dot))) *content-types* :test #'string=)))
        "application/octet-stream")))

(defun %as-directory (root)
  (let ((p (pathname root)))
    (if (or (pathname-name p) (pathname-type p))
        (pathname (concatenate 'string (namestring p) "/"))
        p)))

(defun %file-in (root dirs name)
  "The pathname of NAME under ROOT's DIRS, built from parts so nothing in a request is
   parsed as a namestring (no wildcards, no .., no device)."
  (let* ((dot (position #\. name :from-end t))
         (base (if (and dot (plusp dot)) (subseq name 0 dot) name))
         (type (and dot (plusp dot) (subseq name (1+ dot)))))
    (merge-pathnames (make-pathname :directory (cons :relative dirs) :name base :type type)
                     (%as-directory root))))

(defun %plain-file-p (path)
  (let ((p (probe-file path)))
    (and p (pathname-name p) p)))

(defun static-file (root path &key (index "index.html") (gzip t))
  "(values file gzipped-p content-type) for request PATH (decoded, starting /) under
   directory ROOT, or NIL.  PATH ending in / means its INDEX.  With GZIP, FILE.gz stands in
   for a missing FILE (sent Content-Encoding: gzip, as a web UI's index.html.gz is meant to
   be).  Nothing outside ROOT: no \"..\", no dot files, no backslashes, no wildcards."
  (let* ((rel (string-left-trim "/" path))
         (rel (if (or (zerop (length rel)) (char= (char path (1- (length path))) #\/))
                  (concatenate 'string rel index)
                  rel))
         (parts (%split rel #\/)))
    (unless (some (lambda (p) (or (zerop (length p)) (char= (char p 0) #\.)
                                  (find-if (lambda (c) (find c "\\*?[]{}~;:")) p)
                                  (find-if (lambda (c) (< (char-code c) 32)) p)))
                  parts)
      (let* ((name (car (last parts))) (dirs (butlast parts))
             (type (content-type-for name)))
        (let ((f (%plain-file-p (%file-in root dirs name))))
          (cond (f (values f nil type))
                (gzip (let ((g (%plain-file-p (%file-in root dirs (concatenate 'string name ".gz")))))
                        (and g (values g t type))))))))))

(defun respond-file (request file &key content-type gzipped (cache-control "no-cache"))
  "Answer REQUEST with FILE's bytes, streamed.  CONTENT-TYPE defaults by extension;
   GZIPPED says the bytes are gzip (Content-Encoding)."
  (%claim request)
  (let ((s (request-stream request)))
    (with-open-file (in file :element-type '(unsigned-byte 8))
      (write-head s 200 :content-type (or content-type (content-type-for (file-namestring file)))
                        :content-length (file-length in)
                        :headers (append (and gzipped '(("Content-Encoding" . "gzip")))
                                         (and cache-control (list (cons "Cache-Control" cache-control)))
                                         (request-out-headers request)))
      (unless (string= (request-method request) "HEAD")
        (let ((buf (%octets 65536)))
          (loop for n = (read-sequence buf in) while (plusp n) do (write-sequence buf s :end n))))
      (finish-output s)
      t)))

;;; --- the server -------------------------------------------------------------------------

(defstruct (server (:constructor %make-server))
  host port listener (routes '()) (statics '()) handler
  (concurrency :thread) (read-timeout 30) (max-body (* 64 1024 1024))
  (lock (sb-thread:make-mutex :name "http-server"))
  accept-thread (stop nil) (stop-timeout 5) (name "http") log)

(defmethod print-object ((s server) stream)
  (print-unreadable-object (s stream :type t)
    (format stream "~a http://~a:~a~:[ stopped~;~]" (server-name s) (server-host s) (server-port s)
            (server-running-p s))))

(defun server-running-p (server)
  (and (server-accept-thread server) (not (server-stop server)) t))

(defun server-url (server &optional (path "/"))
  (format nil "http://~a:~d~a" (server-host server) (server-port server) path))

(defun %route-key (method path) (list (if (stringp method) (string-upcase method) method) path))

(defun add-route (server method path handler)
  "Requests for PATH by METHOD go to HANDLER, called with the REQUEST.  METHOD: \"GET\",
   \"POST\", ... or :ANY (GET routes answer HEAD too).  PATH: an exact path, a list of them,
   or a string ending in * for every path with that prefix.  Replaces a route with the
   same METHOD and PATH.  The newest route is tried first."
  (dolist (p (if (listp path) path (list path)) server)
    (let ((key (%route-key method p)))
      (sb-thread:with-mutex ((server-lock server))
        (setf (server-routes server)
              (cons (list (first key) (second key) handler)
                    (remove key (server-routes server)
                            :test (lambda (k r) (and (equal (first k) (first r)) (string= (second k) (second r)))))))))))

(defun remove-route (server method path)
  (let ((key (%route-key method path)))
    (sb-thread:with-mutex ((server-lock server))
      (setf (server-routes server)
            (remove-if (lambda (r) (and (equal (first key) (first r)) (string= (second key) (second r))))
                       (server-routes server))))))

(defun add-static (server prefix directory &key (index "index.html") (gzip t))
  "GET (and HEAD) for paths under PREFIX (\"/novnc/\", or \"/\" for everything) answered
   from the files in DIRECTORY (STATIC-FILE's rules).  Routes are tried first."
  (sb-thread:with-mutex ((server-lock server))
    (push (list prefix directory index gzip) (server-statics server)))
  server)

(defun %path-matches-p (pattern path)
  (let ((n (length pattern)))
    (if (and (plusp n) (char= (char pattern (1- n)) #\*))
        (and (>= (length path) (1- n)) (string= pattern path :end1 (1- n) :end2 (1- n)))
        (string= pattern path))))

(defun %method-matches-p (want method)
  (or (eq want :any) (string= want method) (and (string= want "GET") (string= method "HEAD"))))

(defun %find-route (server method path)
  (find-if (lambda (r) (and (%method-matches-p (first r) method) (%path-matches-p (second r) path)))
           (server-routes server)))

(defun %find-static (server method path)
  (when (member method '("GET" "HEAD") :test #'string=)
    (loop for (prefix dir index gzip) in (server-statics server)
          when (and (>= (length path) (length prefix)) (string= prefix path :end2 (length prefix)))
            do (multiple-value-bind (file gz type)
                   (static-file dir (subseq path (1- (length prefix))) :index index :gzip gzip)
                 (when file (return (list file gz type)))))))

(defun %finish (request value)
  "Send the handler's VALUE as the reply, unless it responded itself."
  (unless (request-responded request)
    (respond request (if (or (stringp value) (typep value '(vector (unsigned-byte 8)))) value ""))))

(defun %dispatch (server request)
  (let* ((method (request-method request)) (path (request-path request))
         (route (%find-route server method path)))
    (cond (route (%finish request (funcall (third route) request)))
          ((let ((st (%find-static server method path)))
             (when st (destructuring-bind (file gz type) st
                        (respond-file request file :gzipped gz :content-type type))
               st)))
          ((server-handler server)
           (let ((v (funcall (server-handler server) request)))
             (if (and (null v) (not (request-responded request)))
                 (respond request "not found" :status 404 :content-type "text/plain; charset=utf-8")
                 (%finish request v))))
          (t (respond request (format nil "no route for ~a ~a" method path)
                      :status 404 :content-type "text/plain; charset=utf-8")))))

(defun %log (server fmt &rest args)
  (let ((log (server-log server)))
    (when log
      (ignore-errors (format log "~&[~a] ~?~%" (server-name server) fmt args) (force-output log)))))

(defun %serve-connection (server accepted)
  "One request on TCP-SOCKET ACCEPTED, answered, and the socket closed.  Stores into
   nothing it was handed (see %ACCEPT-LOOP for why): it wraps the socket afresh."
  (let ((ts (sock:tcp-socket-from accepted)))
   (unwind-protect
       (let* ((s (sock:tcp-socket-stream ts :timeout (server-read-timeout server)))
              (request nil))
         (handler-case
             (progn
               (setf request (read-request s :max-body (server-max-body server)))
               (when request
                 (multiple-value-bind (host port) (sock:tcp-peer ts)
                   (setf (request-peer-host request) host (request-peer-port request) port
                         (request-server request) server))
                 (let ((*request* request)) (%dispatch server request))))
           (http-error (e)
             (when (or (null request) (not (request-responded request)))
               (ignore-errors (write-response s (http-error-status e)
                                              (or (http-error-message e) (status-line (http-error-status e)))))))
           (stream-error () nil)          ; the client went away
           #+sbcl (sb-sys:io-timeout () nil)
           (error (e)
             (%log server "~a ~a failed: ~a" (and request (request-method request))
                   (and request (request-path request)) e)
             (when (or (null request) (not (request-responded request)))
               (ignore-errors (write-response s 500 "Internal Server Error"))))))
    (sock:tcp-close ts))))

(defun %accept-loop (server)
  "Accept until STOP-SERVER says stop; then close every connection still open and the
   listener.  ALL THE BOOKKEEPING IS THIS THREAD'S OWN, in locals: on modus a thread may
   not store an object it made into memory another thread made (its region would be
   collected out from under the reference), so the accepting thread cannot push its
   sockets onto a list in the SERVER, and a connection's thread cannot take itself off
   one.  The loop instead holds (socket . thread) pairs and drops those whose thread has
   finished."
  (let ((listener (server-listener server))
        (live '()))                     ; ((tcp-socket . thread-or-nil) ...)
    (unwind-protect
         (loop until (server-stop server)
               do (let ((ts (handler-case (sock:tcp-accept listener :timeout-ms 100)
                              (error () (sleep 0.05) nil))))
                    (setf live (delete-if (lambda (c) (or (null (cdr c)) (not (sb-thread:thread-alive-p (cdr c)))))
                                          live))
                    (when ts
                      (cond ((server-stop server) (sock:tcp-close ts :abort t))
                            ((eq (server-concurrency server) :serial)
                             (%serve-connection server ts))
                            (t (handler-case
                                   ;; a global function and :ARGUMENTS, not a closure: modus
                                   ;; hands a new thread copies of its arguments and refuses a
                                   ;; closure made here.  So the thread's TS may be a copy of
                                   ;; this one -- the same descriptor -- which is why the stop
                                   ;; path below shuts the socket down and leaves closing it
                                   ;; to its own thread.
                                   (push (cons ts (sb-thread:make-thread
                                                   #'%serve-connection
                                                   :name (format nil "~a connection" (server-name server))
                                                   :arguments (list server ts)))
                                         live)
                                 (error (e) (%log server "connection failed: ~a" e)
                                   (sock:tcp-close ts :abort t))))))))
      (sock:tcp-listener-close listener)
      ;; a handler still writing (an event stream) sees its socket shut and returns, and
      ;; closes it.  SHUT DOWN, NOT CLOSED, here: the descriptor is that thread's to close,
      ;; and closing it twice could close whatever the kernel handed the number to next.
      (dolist (c live) (if (cdr c) (sock:tcp-shutdown (car c)) (sock:tcp-close (car c) :abort t)))
      (let ((deadline (+ (get-internal-real-time) (* (server-stop-timeout server) internal-time-units-per-second))))
        (dolist (c live)
          (let ((left (/ (- deadline (get-internal-real-time)) internal-time-units-per-second)))
            (when (plusp left) (%join (cdr c) left))))))))

(defun start-server (&key (host "127.0.0.1") (port 0) routes static handler
                          (concurrency :thread) (read-timeout 30) (max-body (* 64 1024 1024))
                          (name "http") (log *error-output*) (backlog 64))
  "Listen on HOST:PORT (PORT 0: an ephemeral one, SERVER-PORT says which) and answer
   HTTP.  ROUTES: ((METHOD PATH HANDLER) ...), as ADD-ROUTE takes them.  STATIC: a
   directory served for every GET no route claims, or ((PREFIX DIRECTORY) ...).
   HANDLER: called with each request no route or static file claims; returning NIL
   without responding is a 404.  CONCURRENCY :THREAD (a thread per connection) or
   :SERIAL (each answered on the accepting thread, one at a time).  READ-TIMEOUT:
   seconds a read or write may block (SBCL).  LOG: where handler errors are reported, or
   NIL.  Returns the SERVER, already accepting."
  (let* ((listener (sock:tcp-listen :host host :port port :backlog backlog))
         (server (%make-server :host host :port (sock:tcp-listener-port listener)
                               :listener listener :handler handler :concurrency concurrency
                               :read-timeout read-timeout :max-body max-body :name name :log log)))
    (handler-case
        (progn
          (dolist (r (reverse routes)) (apply #'add-route server r))
          (cond ((null static))
                ((or (stringp static) (pathnamep static)) (add-static server "/" static))
                (t (dolist (st (reverse static)) (apply #'add-static server st))))
          (setf (server-accept-thread server)
                (sb-thread:make-thread (lambda () (%accept-loop server))
                                       :name (format nil "~a accept :~d" name (server-port server))))
          server)
      (error (e) (sock:tcp-listener-close listener) (error e)))))

(defun %join (thread timeout)
  (ignore-errors (sb-thread:join-thread thread :timeout timeout :default nil)))

(defun stop-server (server &key (timeout 5))
  "Stop accepting, close the listener and every connection still open (a handler writing
   one sees a stream error), and wait up to TIMEOUT seconds for their threads.  When this
   returns the port is no longer listening.  T if it was running."
  (let ((was (server-running-p server))
        (acc (server-accept-thread server)))
    (setf (server-stop-timeout server) timeout
          (server-stop server) t)
    (cond ((and acc (not (eq acc sb-thread:*current-thread*)))
           ;; the accept loop closes the listener and the connections on its way out
           (%join acc (+ timeout 1)))
          (t (sock:tcp-listener-close (server-listener server))))
    was))

(defun server-wait (server)
  "Block until SERVER stops (STOP-SERVER from another thread)."
  (let ((acc (server-accept-thread server)))
    (when acc (ignore-errors (sb-thread:join-thread acc :default nil)))))
