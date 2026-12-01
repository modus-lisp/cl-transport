;;;; test/turn-upkeep-test.lisp -- a PULL-mode ICE agent keeps its TURN allocation alive itself.
;;;;   $LISP --script test/turn-upkeep-test.lisp       (sbcl or modus)
;;;; A stand-in TURN server (a UDP socket on 127.0.0.1, read by this same thread) answers
;;;; Refresh, CreatePermission and ChannelBind.  The allocation's lifetime is 4 s and the
;;;; permission/channel intervals are shortened, so within ~7 s of ICE-POLL an agent that
;;;; refreshes sends several of each -- and one that does not sends none.  The first Refresh is
;;;; answered 438 (stale nonce) with a new nonce, which the next must carry.  Exits 0 iff all pass.
(require :asdf)
;; bordeaux-threads comes from quicklisp, and --script skips the init file that loads it
(let ((ql (merge-pathnames "quicklisp/setup.lisp" (user-homedir-pathname))))
  (when (probe-file ql) (load ql)))
(asdf:initialize-source-registry)
(push (truename "./") asdf:*central-registry*)
(asdf:load-system "cl-transport/ice" :verbose nil)
(defpackage #:turn-upkeep-test (:use #:cl #:cl-transport.ice))
(in-package #:turn-upkeep-test)
(defvar *fails* 0) (defvar *checks* 0)
(defun check (what ok &optional detail)
  (incf *checks*) (unless ok (incf *fails*))
  (format t "~a ~a~@[   ~s~]~%" (if ok "ok  " "FAIL") what (and (not ok) detail)) (finish-output))

(defvar *server* (make-instance 'sb-bsd-sockets:inet-socket :type :datagram :protocol :udp))
(sb-bsd-sockets:socket-bind *server* #(127 0 0 1) 0)
(defvar *server-port* (nth-value 1 (sb-bsd-sockets:socket-name *server*)))
(defvar *seen* '())                     ; (type nonce) of every request, newest first
(defvar *stale-sent* nil)

(defun serve-turn ()
  "Answer every request waiting at the stand-in server."
  (let ((buf (make-array 2048 :element-type '(unsigned-byte 8))))
    (loop while (sb-sys:wait-until-fd-usable (sb-bsd-sockets:socket-file-descriptor *server*) :input 0)
          do (multiple-value-bind (b len host port) (sb-bsd-sockets:socket-receive *server* buf nil)
               (declare (ignore b))
               (multiple-value-bind (type tid attrs) (decode-stun (subseq buf 0 len))
                 (let ((nonce (bytes->ascii (or (stun-attr attrs +attr-nonce+) #()))))
                   (push (list type nonce) *seen*)
                   (let ((reply
                           (if (and (= type +turn-refresh+) (not *stale-sent*))
                               (progn (setf *stale-sent* t)
                                      (encode-stun (logior type #x0110) tid
                                                   (list (cons +attr-error-code+ (as-u8vec '(0 0 4 38)))
                                                         (cons +attr-nonce+ (ascii "fresh-nonce")))))
                               (encode-stun (logior type #x0100) tid
                                            (if (= type +turn-refresh+)
                                                (list (cons +attr-lifetime+ (u32be 4)))
                                                '())))))
                     (sb-bsd-sockets:socket-send *server* reply (length reply) :address (list host port)))))))))

(defun run-agent (upkeep secs)
  "An agent with an allocation at the stand-in server, polled for SECS.  UPKEEP NIL is the
control: the same agent with its upkeep switched off (as before this was written)."
  (let* ((agent (make-ice :local-ip "127.0.0.1"))
         (alloc (make-turn-alloc :socket (ice-agent-socket agent) :server-host #(127 0 0 1)
                                 :server-port *server-port* :user "u" :pass "p" :realm "r"
                                 :nonce (ascii "old-nonce") :key (turn-long-term-key "u" "r" "p")
                                 :relay-ip "127.0.0.1" :relay-port 1 :lifetime 4)))
    (setf (gethash "10.1.2.3" (turn-alloc-perms alloc)) t
          (gethash #x4000 (turn-alloc-chan->peer alloc)) (cons "10.1.2.3" 5000)
          (gethash "10.1.2.3:5000" (turn-alloc-peer->chan alloc)) #x4000
          (ice-agent-turn agent) alloc)
    (ice-serve agent :mode :pull)
    (unless upkeep (setf (cl-transport.ice::ice-agent-turn-maint agent)
                         (cl-transport.ice::make-%pull-turn :refresh-at most-positive-fixnum
                                                            :perms-at most-positive-fixnum
                                                            :chans-at most-positive-fixnum)))
    (let ((end (+ (get-internal-real-time) (* secs internal-time-units-per-second))))
      (loop while (< (get-internal-real-time) end)
            do (ice-poll agent :timeout 0.02) (serve-turn)))
    (prog1 (ice-turn-upkeep-stats agent)
      (setf (ice-agent-turn agent) nil)         ; no release Refresh at close: not under test
      (ice-close agent))))

(let ((*turn-permission-refresh-seconds* 2) (*turn-channel-refresh-seconds* 3))
  (let ((st (run-agent t 7)))
    (check "the allocation is refreshed before each lifetime (4 s) runs out" (>= (getf st :refreshes) 2) st)
    (check "a 438 stale nonce is answered with the new nonce"
           (and *stale-sent* (find-if (lambda (s) (and (= (first s) +turn-refresh+)
                                                         (equal (second s) "fresh-nonce")))
                                      *seen*)))
    (check "permissions are renewed" (>= (getf st :perm-refreshes) 2) st)
    (check "channel bindings are renewed" (>= (getf st :chan-refreshes) 1) st)
    (check "nothing failed" (zerop (getf st :failures)) st))
  (setf *seen* '())
  (let ((st (run-agent nil 7)))
    (check "control: with the upkeep off, nothing is sent -- the allocation would lapse"
           (and (null *seen*) (zerop (getf st :refreshes))) st)))

(format t "~d/~d~%" (- *checks* *fails*) *checks*)
(sb-ext:exit :code (if (zerop *fails*) 0 1) :abort t)
