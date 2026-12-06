;;;; src/sockets.lisp -- portable UDP and TCP on sb-bsd-sockets: SBCL and modus.
;;;;
;;;; Written against SBCL's own sb-bsd-sockets and SB-SYS:WAIT-UNTIL-FD-USABLE --
;;;; no usocket -- because modus provides exactly that API (its net/sb-sys-shim),
;;;; so the same code serves a program on SBCL and on hosted modus.  No threads:
;;;; everything here either returns at once or waits with a timeout the caller
;;;; gives, so it fits an event loop and modus's actors.
;;;;
;;;; UDP: one socket, many peers.  A UDP-ENDPOINT sorts arriving datagrams by
;;;; source address into per-peer queues; a peer's handle reads from its own queue
;;;; (pumping the socket when it is empty, queueing what arrives for the others).
;;;; A datagram from an address with no handle is kept only if the endpoint's
;;;; ADMIT predicate wants it -- e.g. a protocol's handshake opener -- and
;;;; UDP-ACCEPT hands it out with a handle for its sender.
;;;;
;;;; TCP: a TCP-SOCKET keeps its OWN receive buffer rather than a Lisp stream's, so
;;;; "is there input?" has one answer -- bytes buffered, or the descriptor
;;;; readable -- and an event loop never waits on a descriptor while bytes sit
;;;; unseen above it.  TCP-READ-EXACTLY's deadline covers the whole request.
;;;;
;;;; WAIT-READABLE waits on any mix of TCP sockets, listeners and one UDP
;;;; endpoint.  There is no portable multi-descriptor wait, so it checks each
;;;; descriptor and sleeps in slices of 10 ms on one of them: a TCP readiness is
;;;; seen at most that late, a UDP one at once.

(defpackage #:cl-transport.sockets
  (:use #:cl)
  (:export
   ;; addresses
   #:dotted-quad #:resolve-host
   ;; UDP
   #:udp-endpoint #:udp-endpoint-p #:udp-open #:udp-close #:udp-closed-p #:udp-local-port
   #:udp-endpoint-received #:udp-endpoint-dropped #:udp-endpoint-peer-count #:udp-endpoint-strangers
   #:udp-pump #:udp-send
   #:udp-peer #:udp-peer-p #:udp-peer-handle #:udp-peer-host #:udp-peer-port #:udp-peer-ready-p
   #:udp-peer-read #:udp-peer-write #:udp-peer-close
   #:udp-accept #:udp-accept-pending-p #:udp-offer
   ;; TCP
   #:tcp-socket #:tcp-socket-p #:tcp-connect #:tcp-listen #:tcp-listener-port #:tcp-accept
   #:tcp-listener-close #:tcp-read-exactly #:tcp-read-available #:tcp-buffered-p
   #:tcp-write #:tcp-shutdown-output #:tcp-shutdown #:tcp-close #:tcp-closed-p
   ;; TCP as a Lisp stream (what usocket's SOCKET-STREAM gave), and who is at the other end
   #:tcp-socket-sock #:tcp-socket-from #:tcp-socket-stream #:tcp-peer #:tcp-local-port
   ;; waiting
   #:wait-readable #:seconds-until))

(in-package #:cl-transport.sockets)

(defun seconds-until (deadline)
  "Seconds from now until DEADLINE (an absolute GET-INTERNAL-REAL-TIME), or NIL."
  (and deadline (/ (float (- deadline (get-internal-real-time)) 1d0) internal-time-units-per-second)))

(defun %octets (n) (make-array n :element-type '(unsigned-byte 8)))
(defun %simple (v) (coerce v '(simple-array (unsigned-byte 8) (*))))

;;; --- addresses -------------------------------------------------------------------

(defun dotted-quad (host)
  "#(a b c d) for a dotted-quad string, else NIL."
  (let ((parts '()) (start 0))
    (loop for dot = (position #\. host :start start)
          do (push (subseq host start dot) parts)
             (if dot (setf start (1+ dot)) (return)))
    (when (= (length parts) 4)
      (let ((nums (mapcar (lambda (p) (ignore-errors (parse-integer p))) (nreverse parts))))
        (when (every (lambda (n) (and n (<= 0 n 255))) nums)
          (coerce nums 'vector))))))

(defun resolve-host (host)
  "HOST -- a dotted quad, a name, or a 4-element vector -- as a 4-element vector.
   A string is checked first: on modus a string also satisfies (VECTOR (UNSIGNED-BYTE 8))."
  (cond ((stringp host)
         (or (dotted-quad host)
             (sb-bsd-sockets:host-ent-address (sb-bsd-sockets:get-host-by-name host))))
        ((vectorp host) host)
        (t (error "not a host: ~s" host))))

(defun %fd-of (s)
  (sb-bsd-sockets:socket-file-descriptor
   (cond ((tcp-socket-p s) (tcp-socket-sock s))
         ((udp-endpoint-p s) (udp-endpoint-socket s))
         (t s))))

(defun %readable-p (s seconds)
  (ignore-errors (sb-sys:wait-until-fd-usable (%fd-of s) :input (max 0 seconds))))

;;; --- UDP ---------------------------------------------------------------------------

(defstruct (udp-endpoint (:constructor %make-udp-endpoint (socket admit max-queue max-strangers)))
  socket admit max-queue max-strangers
  (peers (make-hash-table :test 'equal))   ; (host-octets port) -> UDP-PEER
  (strangers '())                          ; ((key . datagram) ...), newest first
  (received 0) (dropped 0) (closed nil))

(defstruct (udp-peer (:constructor %make-udp-peer (endpoint key host port)))
  endpoint key host port (queue '()) (tail '())
  (handle-port nil))                       ; whatever the caller wrapped it in

(defun udp-open (&key (host "127.0.0.1") (port 0) (admit (constantly nil))
                   (max-queue 256) (max-strangers 64))
  "A UDP endpoint bound to HOST:PORT (loopback, ephemeral by default).  ADMIT is
   called with a datagram from an address that has no peer handle; true keeps it
   for UDP-ACCEPT (at most MAX-STRANGERS, the oldest dropped).  MAX-QUEUE bounds
   each peer's queue."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp)))
    (handler-case (sb-bsd-sockets:socket-bind s (resolve-host host) port)
      (error (e) (ignore-errors (sb-bsd-sockets:socket-close s)) (error e)))
    (%make-udp-endpoint s admit max-queue max-strangers)))

(defun udp-local-port (ep) (nth-value 1 (sb-bsd-sockets:socket-name (udp-endpoint-socket ep))))
(defun udp-closed-p (ep) (udp-endpoint-closed ep))
(defun udp-endpoint-peer-count (ep) (hash-table-count (udp-endpoint-peers ep)))

(defun udp-close (ep)
  (unless (udp-endpoint-closed ep)
    (setf (udp-endpoint-closed ep) t)
    (ignore-errors (sb-bsd-sockets:socket-close (udp-endpoint-socket ep)))))

(defun %key (host port) (list (coerce (resolve-host host) 'list) port))

(defun %enqueue (peer datagram)
  (let ((cell (list datagram)))
    (if (udp-peer-queue peer)
        (setf (cdr (udp-peer-tail peer)) cell)
        (setf (udp-peer-queue peer) cell))
    (setf (udp-peer-tail peer) cell)
    (when (> (length (udp-peer-queue peer)) (udp-endpoint-max-queue (udp-peer-endpoint peer)))
      (pop (udp-peer-queue peer)))))

(defun %dequeue (peer)
  (prog1 (pop (udp-peer-queue peer))
    (unless (udp-peer-queue peer) (setf (udp-peer-tail peer) nil))))

(defun %receive-one (ep)
  "Read one waiting datagram and file it.  T if one was read."
  (let ((buf (%octets 65536)))
    (multiple-value-bind (b size host port)
        (handler-case (sb-bsd-sockets:socket-receive (udp-endpoint-socket ep) buf (length buf))
          (error () (values nil nil nil nil)))
      (declare (ignore b))
      (when (and size host)
        (incf (udp-endpoint-received ep))
        (let* ((datagram (%simple (subseq buf 0 size)))
               (key (list (coerce host 'list) port))
               (peer (gethash key (udp-endpoint-peers ep))))
          (cond
            (peer (%enqueue peer datagram))
            ((and (funcall (udp-endpoint-admit ep) datagram)
                  (not (assoc key (udp-endpoint-strangers ep) :test #'equal)))
             (push (cons key datagram) (udp-endpoint-strangers ep))
             (when (> (length (udp-endpoint-strangers ep)) (udp-endpoint-max-strangers ep))
               (setf (udp-endpoint-strangers ep)
                     (subseq (udp-endpoint-strangers ep) 0 (udp-endpoint-max-strangers ep)))))
            (t (incf (udp-endpoint-dropped ep)))))
        t))))

(defun udp-pump (ep &key (timeout-ms 0))
  "Wait up to TIMEOUT-MS for input, then read every datagram already waiting.
   Returns the number read."
  (if (udp-endpoint-closed ep)
      0
      (let ((n 0))
        (when (%readable-p ep (/ (max 0 timeout-ms) 1000))
          (loop while (and (%receive-one ep) (progn (incf n) t) (%readable-p ep 0))))
        n)))

(defun udp-send (ep host port octets)
  "Send OCTETS as one datagram to HOST:PORT.  :OK or :CLOSED."
  (handler-case
      (progn (sb-bsd-sockets:socket-send (udp-endpoint-socket ep) octets (length octets)
                                         :address (list (resolve-host host) port))
             :ok)
    (error () :closed)))

(defun udp-peer-handle (ep host port)
  "A handle for datagrams to and from HOST:PORT through EP.  Signals if one is open."
  (let ((key (%key host port)))
    (when (gethash key (udp-endpoint-peers ep))
      (error "a handle for ~a:~d is already open" host port))
    ;; a datagram this address sent before the handle existed is not the handle's
    (setf (udp-endpoint-strangers ep) (remove key (udp-endpoint-strangers ep) :key #'car :test #'equal))
    (setf (gethash key (udp-endpoint-peers ep))
          (%make-udp-peer ep key (first key) port))))

(defun udp-peer-ready-p (peer) (and (udp-peer-queue peer) t))

(defun udp-peer-read (peer deadline)
  "The next datagram from PEER, waiting until DEADLINE (an absolute
   GET-INTERNAL-REAL-TIME, or NIL for no limit).  (values octets status), STATUS
   :ok, :timeout or :eof (the endpoint closed)."
  (let ((ep (udp-peer-endpoint peer)))
    (loop
      (cond ((udp-endpoint-closed ep) (return (values (%octets 0) :eof)))
            ((udp-peer-queue peer) (return (values (%dequeue peer) :ok))))
      (let ((wait (seconds-until deadline)))
        (when (and wait (<= wait 0)) (return (values (%octets 0) :timeout)))
        (udp-pump ep :timeout-ms (if wait (ceiling (* 1000 wait)) 1000))))))

(defun udp-peer-write (peer octets)
  "Send OCTETS to PEER as one datagram.  :OK or :CLOSED."
  (udp-send (udp-peer-endpoint peer) (coerce (udp-peer-host peer) 'vector) (udp-peer-port peer) octets))

(defun udp-peer-close (peer)
  "Forget PEER (the endpoint stays open for the others)."
  (remhash (udp-peer-key peer) (udp-endpoint-peers (udp-peer-endpoint peer))))

(defun udp-accept (ep &key (timeout-ms 0))
  "The oldest admitted stranger's datagram, with a handle for its sender holding
   it queued.  (values peer host port), or NIL if none arrives in TIMEOUT-MS."
  (when (null (udp-endpoint-strangers ep)) (udp-pump ep :timeout-ms timeout-ms))
  (let ((entry (car (last (udp-endpoint-strangers ep)))))
    (when entry
      (setf (udp-endpoint-strangers ep) (butlast (udp-endpoint-strangers ep)))
      (destructuring-bind ((host port) . datagram) entry
        (let ((peer (%make-udp-peer ep (car entry) host port)))
          (setf (gethash (car entry) (udp-endpoint-peers ep)) peer)
          (%enqueue peer datagram)
          (values peer (format nil "~{~d~^.~}" host) port))))))

(defun udp-accept-pending-p (ep) (and (udp-endpoint-strangers ep) t))

(defun udp-offer (ep host port datagram)
  "Put DATAGRAM, from HOST:PORT, where UDP-ACCEPT will find it, as if a stranger
   had just sent it (when nothing is open or waiting for that address)."
  (let ((key (%key host port)))
    (unless (or (gethash key (udp-endpoint-peers ep))
                (assoc key (udp-endpoint-strangers ep) :test #'equal))
      (push (cons key datagram) (udp-endpoint-strangers ep)))))

;;; --- TCP ---------------------------------------------------------------------------

(defconstant +tcp-recv-chunk+ 65536)

(defvar +no-octets+ (%octets 0) "The empty buffer: read-only, shared.")

(defstruct (tcp-socket (:constructor %make-tcp-socket (sock)))
  sock (buf (%octets 0)) (pos 0) (eof nil) (closed nil)
  (rx nil)                              ; the receive buffer, made once (see %FILL)
  (lstream nil))                        ; the Lisp stream over it, once asked for (TCP-SOCKET-STREAM)

(defun tcp-closed-p (ts) (tcp-socket-closed ts))
(defun %buffered (ts) (- (length (tcp-socket-buf ts)) (tcp-socket-pos ts)))
(defun tcp-buffered-p (ts)
  "Whether TS has bytes in hand: in its own buffer, or in its stream's (TCP-SOCKET-STREAM)."
  (and (tcp-socket-p ts)
       (or (plusp (%buffered ts))
           (let ((s (tcp-socket-lstream ts)))
             (and s (open-stream-p s) (ignore-errors (listen s)) t)))))

(defun %receive (sock rx)
  "One receive into the octet buffer RX: (values rx bytes-read), 0 at end of stream or on
   an error.  SBCL's SB-BSD-SOCKETS:SOCKET-RECEIVE copies what it read into the buffer one
   (SETF ELT) at a time -- measured, the net thread of a cl-consensus node spent half its
   time there: 8 peers fetching 1 MB blocks over loopback moved 42 MB/s, and 107 MB/s
   with read(2) straight into the pinned buffer --
   so on SBCL it is read(2); elsewhere (modus) SOCKET-RECEIVE, with an explicit octet buffer
   (given NIL, SBCL allocates a CHARACTER one)."
  #+sbcl
  (loop (multiple-value-bind (n errno)
            (sb-sys:with-pinned-objects (rx)
              (sb-unix:unix-read (sb-bsd-sockets:socket-file-descriptor sock)
                                 (sb-sys:vector-sap rx) (length rx)))
          (cond (n (return (values rx n)))
                ((eql errno sb-unix:eintr))                ; interrupted: again
                (t (return (values rx 0))))))
  #-sbcl
  (handler-case (sb-bsd-sockets:socket-receive sock rx (length rx))
    (error () (values nil 0))))

(defun %fill (ts seconds)
  "Wait up to SECONDS for input and read what is there.  NIL if nothing came; end
   of stream sets EOF."
  (when (and (not (tcp-socket-eof ts)) (%readable-p ts seconds))
    ;; ONE RECEIVE BUFFER PER SOCKET, and what is kept is sized to what came: a fresh 64 KB
    ;; buffer per read, then CONCATENATE and SUBSEQ, was most of what a Pi Zero board's desk
    ;; session allocated -- its RFB server and gateway talk over in-process TCP, a read per input.
    (let ((rx (or (tcp-socket-rx ts) (setf (tcp-socket-rx ts) (%octets +tcp-recv-chunk+)))))
      (multiple-value-bind (buf n) (%receive (tcp-socket-sock ts) rx)
        (declare (ignore buf))
        (if (or (null n) (zerop n))
            (setf (tcp-socket-eof ts) t)
            (let* ((old (tcp-socket-buf ts)) (pos (tcp-socket-pos ts)) (left (- (length old) pos))
                   (new (%octets (+ left n))))
              (replace new old :start2 pos)
              (replace new rx :start1 left :end2 n)
              (setf (tcp-socket-buf ts) new (tcp-socket-pos ts) 0)))
        t))))

(defun %take (ts n)
  "The next N buffered bytes.  All of them, from the start: the buffer itself (%FILL makes a
   new one rather than writing into it, so it is the caller's)."
  (let ((buf (tcp-socket-buf ts)) (pos (tcp-socket-pos ts)))
    (if (and (zerop pos) (= n (length buf)))
        (progn (setf (tcp-socket-buf ts) +no-octets+) buf)
        (prog1 (subseq buf pos (+ pos n))
          (incf (tcp-socket-pos ts) n)))))

(defun tcp-read-exactly (ts n deadline)
  "Exactly N bytes from TS, by DEADLINE (absolute GET-INTERNAL-REAL-TIME, or NIL):
   the deadline covers the whole request, not each byte.  (values octets status),
   STATUS :ok, or :eof / :timeout with the bytes that did arrive."
  (loop
    (when (>= (%buffered ts) n) (return (values (%take ts n) :ok)))
    (when (tcp-socket-eof ts) (return (values (%take ts (%buffered ts)) :eof)))
    (let ((wait (seconds-until deadline)))
      (when (and wait (<= wait 0)) (return (values (%take ts (%buffered ts)) :timeout)))
      (unless (%fill ts (or wait 3600))
        (when wait (return (values (%take ts (%buffered ts)) :timeout)))))))

(defun tcp-read-available (ts)
  "Whatever bytes TS has now, without waiting.  (values octets eof-p)."
  (when (zerop (%buffered ts)) (%fill ts 0))
  (values (%take ts (%buffered ts)) (and (tcp-socket-eof ts) (zerop (%buffered ts)))))

(defun tcp-write (ts octets)
  "Write all of OCTETS.  :OK or :CLOSED."
  (handler-case
      (let ((v (%simple octets)) (sent 0))
        (loop while (< sent (length v))
              do (let ((n (sb-bsd-sockets:socket-send (tcp-socket-sock ts)
                                                      (if (zerop sent) v (subseq v sent))
                                                      (- (length v) sent))))
                   (when (or (null n) (<= n 0)) (return-from tcp-write :closed))
                   (incf sent n)))
        :ok)
    (error () :closed)))

;;; --- TCP as a Lisp stream ---------------------------------------------------------
;;;
;;; For code that talks a protocol through READ-BYTE / READ-LINE / WRITE-SEQUENCE -- an
;;; HTTP server, a Bitcoin peer, a SOCKS proxy -- rather than through TCP-READ-EXACTLY.
;;; ONE OR THE OTHER per socket: the stream has its own input buffer, so bytes this
;;; socket has already buffered for TCP-READ-EXACTLY would be invisible to it, and bytes
;;; the stream has buffered are invisible to TCP-READ-AVAILABLE.  Asking for a stream
;;; after reading through the socket's own buffer is therefore an error rather than a
;;; silent loss.  WAIT-READABLE and TCP-CLOSE know about the stream.

(defun tcp-socket-from (sock)
  "A fresh TCP-SOCKET over SOCK, a connected SB-BSD-SOCKETS socket (or the socket of
   another TCP-SOCKET).  For the thread a connection is handed to on modus: a thread there
   gets COPIES of its arguments in memory it may not store its own objects into, so it
   wraps the socket afresh rather than fill the copy's buffers."
  (%make-tcp-socket (if (tcp-socket-p sock) (tcp-socket-sock sock) sock)))

(defun tcp-socket-stream (ts &key (element-type '(unsigned-byte 8)) timeout)
  "A bidirectional Lisp stream over TCP-SOCKET TS, made the first time it is asked for
   and the same stream after (ELEMENT-TYPE and TIMEOUT only count the first time).
   ELEMENT-TYPE is (UNSIGNED-BYTE 8) by default; CHARACTER for a text protocol; :DEFAULT
   for a bivalent stream where the Lisp has one (SBCL).  TIMEOUT, seconds, bounds each
   blocking read or write on SBCL (an SB-SYS:IO-TIMEOUT); modus accepts it and ignores
   it.  Output is buffered: FINISH-OUTPUT sends."
  (or (tcp-socket-lstream ts)
      (progn
        (when (plusp (%buffered ts))
          (error "tcp-socket-stream: ~d bytes were already read through the socket's own ~
                  buffer; a stream would not see them" (%buffered ts)))
        (setf (tcp-socket-lstream ts)
              (sb-bsd-sockets:socket-make-stream (tcp-socket-sock ts)
                                                 :input t :output t
                                                 :element-type element-type
                                                 :buffering :full
                                                 :timeout timeout)))))

(defun %dotted (address)
  (and (vectorp address) (= (length address) 4) (format nil "~{~d~^.~}" (coerce address 'list))))

(defun tcp-peer (ts)
  "(values host port) of TS's other end: HOST a dotted quad.  NIL when the kernel will not
   say (the peer already gone)."
  (multiple-value-bind (address port)
      (ignore-errors (sb-bsd-sockets:socket-peername (if (tcp-socket-p ts) (tcp-socket-sock ts) ts)))
    (if address (values (%dotted address) port) nil)))

(defun tcp-local-port (ts)
  "The local port of TS (a TCP-SOCKET)."
  (nth-value 1 (sb-bsd-sockets:socket-name (if (tcp-socket-p ts) (tcp-socket-sock ts) ts))))

(defun tcp-shutdown-output (ts)
  "Half-close: the peer reads end of stream; we can still read."
  (ignore-errors (sb-bsd-sockets:socket-shutdown (tcp-socket-sock ts) :direction :output)))

(defun tcp-shutdown (ts &key (direction :io))
  "Shut TS down (:IO both ways, :INPUT, :OUTPUT) without closing it: a thread blocked
   reading it wakes to end of stream, and the descriptor stays its owner's to close."
  (ignore-errors (sb-bsd-sockets:socket-shutdown (tcp-socket-sock ts) :direction direction)))

(defun tcp-close (ts &key abort)
  "Close TS.  A stream made by TCP-SOCKET-STREAM has its output sent first (unless ABORT),
   as closing the stream would; then both directions are shut down and it is closed.  To
   wake ANOTHER thread blocked reading TS, use TCP-SHUTDOWN and let that thread close it:
   closing a descriptor does not wake a reader on Linux, and on SBCL closing a stream
   another thread is inside is a race."
  (unless (tcp-socket-closed ts)
    (setf (tcp-socket-closed ts) t)
    (let ((stream (tcp-socket-lstream ts)))
      (when (and stream (not abort)) (ignore-errors (finish-output stream))))
    (ignore-errors (sb-bsd-sockets:socket-shutdown (tcp-socket-sock ts) :direction :io))
    (ignore-errors (sb-bsd-sockets:socket-close (tcp-socket-sock ts)))))

(defun tcp-connect (host port &key (timeout-secs 10))
  "A TCP-SOCKET connected to HOST:PORT.  TIMEOUT-SECS bounds the connect: a
   non-blocking connect, waited out with poll(2).  On SBCL and on modus (whose
   sb-bsd-sockets has NON-BLOCKING-MODE, OPERATION-IN-PROGRESS for EINPROGRESS, and a
   polling WAIT-UNTIL-FD-USABLE :OUTPUT); anywhere else it is the kernel's."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp))
        (addr (resolve-host host)))
    (handler-case
        (progn
          #+(or sbcl modus)
          (progn
            (setf (sb-bsd-sockets:non-blocking-mode s) t)
            (handler-case (sb-bsd-sockets:socket-connect s addr port)
              (sb-bsd-sockets:operation-in-progress () nil)
              ;; modus on Windows before 2026-12-06: Winsock's WSAEWOULDBLOCK came through
              ;; as EAGAIN (11), a plain SOCKET-ERROR, for the same connect under way
              #+modus
              (sb-bsd-sockets:socket-error (e)
                (unless (eql (sb-bsd-sockets:socket-error-errno e) 11) (error e))))
            (unless (sb-sys:wait-until-fd-usable (sb-bsd-sockets:socket-file-descriptor s) :output timeout-secs)
              (error "connect to ~a:~d timed out" host port))
            ;; the connect's outcome: a refused one shows as an error on the peer name
            (sb-bsd-sockets:socket-peername s)
            (setf (sb-bsd-sockets:non-blocking-mode s) nil))
          #-(or sbcl modus)
          (progn timeout-secs (sb-bsd-sockets:socket-connect s addr port))
          (ignore-errors (setf (sb-bsd-sockets:sockopt-tcp-nodelay s) t))
          (%make-tcp-socket s))
      (error (e) (ignore-errors (sb-bsd-sockets:socket-close s)) (error e)))))

(defun tcp-listen (&key (host "127.0.0.1") (port 0) (backlog 16))
  "A listening socket on HOST (loopback by default) and PORT (0 = ephemeral)."
  (let ((s (make-instance 'sb-bsd-sockets:inet-socket :type :stream :protocol :tcp)))
    (handler-case
        (progn
          (setf (sb-bsd-sockets:sockopt-reuse-address s) t)
          (sb-bsd-sockets:socket-bind s (resolve-host host) port)
          (sb-bsd-sockets:socket-listen s backlog)
          s)
      (error (e) (ignore-errors (sb-bsd-sockets:socket-close s)) (error e)))))

(defun tcp-listener-port (listener) (nth-value 1 (sb-bsd-sockets:socket-name listener)))
(defun tcp-listener-close (listener) (ignore-errors (sb-bsd-sockets:socket-close listener)))

(defun tcp-accept (listener &key timeout-ms)
  "The next connection as a TCP-SOCKET, or NIL if TIMEOUT-MS passes first (or the
   accept fails: out of descriptors, or the connection went away first)."
  (when (%readable-p listener (if timeout-ms (/ timeout-ms 1000) 3600))
    (let ((s (handler-case (sb-bsd-sockets:socket-accept listener) (error () nil))))
      (when s
        (ignore-errors (setf (sb-bsd-sockets:sockopt-tcp-nodelay s) t))
        (%make-tcp-socket s)))))

;;; --- waiting -------------------------------------------------------------------------

(defun wait-readable (sockets timeout-ms &key udp)
  "The members of SOCKETS (TCP-SOCKETs and listeners) readable within TIMEOUT-MS --
   bytes already buffered count.  UDP, an endpoint, ends the wait too when it has
   input (it is pumped).  Checks every descriptor, then sleeps in slices of 10 ms
   on UDP if given, else on the first socket."
  (let ((deadline (+ (get-internal-real-time) (round (* timeout-ms internal-time-units-per-second) 1000)))
        (pumped 0))                     ; datagrams the last slice's pump read
    (loop
      (let ((ready (remove-if-not (lambda (s) (or (tcp-buffered-p s) (%readable-p s 0))) sockets)))
        (when (or ready (plusp pumped) (and udp (plusp (udp-pump udp :timeout-ms 0))))
          (return ready))
        (let ((left (- deadline (get-internal-real-time))))
          (when (<= left 0) (return nil))
          (let ((slice (min 1/100 (/ left internal-time-units-per-second))))
            ;; A datagram that arrives during the slice is read by this pump, so its count
            ;; is what ends the wait: the next pump finds nothing left to read.
            (cond (udp (setf pumped (udp-pump udp :timeout-ms (round (* slice 1000)))))
                  (sockets (%readable-p (first sockets) slice))
                  (t (sleep slice)))))))))
