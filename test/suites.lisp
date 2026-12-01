;;;; test/suites.lisp — every offline suite, each in a fresh image on $LISP, side by side.
;;;;
;;;; PROCESSES, NOT THIS IMAGE.  Each suite is a script that is also the check on modus
;;;; (`modus --script inspect/sockets.lisp'), and several need an image of their own:
;;;; the gate suites rewrite SB-BSD-SOCKETS:SOCKET-CONNECT and friends and check what is
;;;; left behind after DISARM, and http-connect and socks-client check that usocket and
;;;; bordeaux-threads are NOT loaded -- which an image that has loaded cl-transport/ice
;;;; cannot say.  They run at once, so the wall time is the slowest one's (turn-upkeep,
;;;; about 15 s).  CL-TRANSPORT/TEST depends on every system they load, so ASDF has
;;;; compiled each before any child starts and the children only load fasls.
;;;;
;;;; A failure SIGNALS: test-op ignores what PERFORM returns.

(defpackage #:cl-transport.test (:use #:cl) (:export #:run #:*suites*))
(in-package #:cl-transport.test)

(defparameter *suites*
  '("inspect/sockets.lisp" "inspect/http-server.lisp" "inspect/tcp.lisp"
    "inspect/transport-gate.lisp" "inspect/gate-hooks.lisp" "inspect/gate-threads.lisp"
    "inspect/http-connect.lisp" "inspect/socks-client.lisp"
    "test/loop-test.lisp" "test/turn-upkeep-test.lisp")
  "Each a script, run as `$LISP --script FILE' from the repo directory; exit 0 is a pass.")

(defparameter *timeout-seconds* 300
  "A suite still running after this is killed and counts as a failure.")

(defun lisp () (or (uiop:getenv "LISP") "sbcl"))

(defun tail-lines (text n)
  "The last N lines of TEXT that are not compiler chatter (lines starting with ;)."
  (let ((lines (remove-if (lambda (l) (or (zerop (length l)) (char= (char l 0) #\;)))
                          (uiop:split-string text :separator '(#\Newline)))))
    (last lines n)))

(defun run ()
  (let* ((repo (asdf:system-source-directory "cl-transport"))
         (workspace (uiop:pathname-parent-directory-pathname repo))
         (logs (uiop:ensure-directory-pathname
                (format nil "~acl-transport-test-~36r/" (uiop:temporary-directory)
                        (random (expt 36 8) (make-random-state t)))))
         (failed '()))
    (ensure-directories-exist logs)
    ;; The children find the siblings (bobbin, seal, natrium, cram) where this image did:
    ;; beside the repo.  Each suite pushes the repo itself onto the central registry first.
    (setf (uiop:getenv "CL_SOURCE_REGISTRY")
          (format nil "(:source-registry (:tree ~s) (:exclude \"vendor\" \"deps\" \".claude\" \".git\") ~
                       :inherit-configuration)" (namestring workspace)))
    (unwind-protect
         (let* ((runs (loop for suite in *suites*
                            for log = (merge-pathnames (substitute #\- #\/ suite) logs)
                            collect (list suite log
                                          (uiop:launch-program (list (lisp) "--script" suite)
                                                               :directory repo :input nil
                                                               :output log :error-output :output
                                                               :if-output-exists :supersede))))
                (deadline (+ (get-universal-time) *timeout-seconds*)))
           (loop while (and (some (lambda (r) (uiop:process-alive-p (third r))) runs)
                            (< (get-universal-time) deadline))
                 do (sleep 0.2))
           (dolist (r runs)
             (destructuring-bind (suite log process) r
               (let* ((alive (uiop:process-alive-p process))
                      (code (if alive
                                (progn (uiop:terminate-process process :urgent t) :timeout)
                                (uiop:wait-process process)))
                      (text (or (ignore-errors (uiop:read-file-string log)) ""))
                      (ok (eql code 0)))
                 (when alive (uiop:wait-process process))
                 (format t "~&~%== ~a~%" suite)
                 ;; a pass shows its summary; a failure shows everything it printed
                 (format t "~{   ~a~%~}" (if ok (tail-lines text 2) (tail-lines text 60)))
                 (unless ok
                   (if (eq code :timeout)
                       (format t "   FAILED (still running after ~d s): ~a~%" *timeout-seconds* suite)
                       (format t "   FAILED (exit ~a): ~a~%" code suite))
                   (push suite failed)))))
           (finish-output)
           (when failed
             (error "cl-transport: ~d suite~:p failed: ~{~a~^, ~}" (length failed) (reverse failed)))
           t)
      (uiop:delete-directory-tree logs :validate t :if-does-not-exist :ignore))))
