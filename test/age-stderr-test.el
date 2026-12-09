;;; age-stderr-test.el --- age.el stderr tests -*- lexical-binding: t; -*-

(require 'ert)
(require 'cl-lib)
(require 'age)

(defconst age-stderr-test-program
  "#!/bin/sh
if [ \"$1\" = --version ]; then echo v1.4.0; exit 0; fi
for arg; do
  case $arg in --decrypt)
    printf 'age: error: no identity matched any of the recipients\\n' >&2
    printf 'age: report unexpected or unhelpful errors\\n' >&2
    exit 1;;
  esac
done
while [ $# -gt 0 ]; do
  case $1 in --output) out=$2; shift;; --) in=$2; shift;; esac
  shift
done
printf 'age: warning: legacy key\\n' >&2
cat \"$in\" > \"$out\"
"
  "Stand-in for `age-program' that warns on encrypt and fails on decrypt.")

(defmacro age-stderr-test-with-program (&rest body)
  "Run BODY with `age-program' set to a stand-in age client."
  (declare (indent 0))
  `(let* ((program (make-temp-file "age-stub"))
          (age--configurations
           (list (list 'Age (cons 'program program) (cons 'version "1.4.0"))))
          (age-default-identity nil)
          (age--displayed-warnings nil)
          (displayed nil))
     (unwind-protect
         (progn
           (with-temp-file program (insert age-stderr-test-program))
           (set-file-modes program #o700)
           (cl-letf (((symbol-function 'display-warning)
                      (lambda (type message &rest _)
                        (push (list type message) displayed))))
             ,@body))
       (delete-file program))))

(ert-deftest age-stderr-split-lines ()
  (age-stderr-test-with-program
    (let ((context (age-make-context))
          (buffer (generate-new-buffer " *age-stderr-test*")))
      (unwind-protect
          (let ((process (make-pipe-process :name "age-stderr-test"
                                            :buffer buffer :noquery t)))
            (with-current-buffer buffer
              (setq-local age-read-point (point-min))
              (setq-local age-context context))
            (age--process-stderr-filter process "age: warn")
            (should-not (age-context-result-for context 'warning))
            (age--process-stderr-filter process "ing: legacy key\nage: err")
            (age--process-stderr-filter process "or: bad\nno newline")
            (should (equal (age-context-result-for context 'warning)
                           '("legacy key")))
            (should (equal (age-context-result-for context 'error)
                           '((age-error "bad"))))
            (should (age-context-result-for context 'age-failed))
            (with-current-buffer buffer
              (should (equal (buffer-string)
                             (concat "age: warning: legacy key\n"
                                     "age: error: bad\n"
                                     "no newline"))))
            (delete-process process))
	(kill-buffer buffer)))))

(ert-deftest age-stderr-warning-does-not-fail-encrypt ()
  (age-stderr-test-with-program
    (dotimes (_ 2)
      (should (equal (age-encrypt-string (age-make-context) "secret"
                                         '("age1recipient"))
                     "secret")))
    (should (equal displayed '((age "legacy key"))))))

(ert-deftest age-stderr-error-is-reported ()
  (age-stderr-test-with-program
    (let* ((context (age-make-context))
           (err (should-error (age-decrypt-string context "cipher")
                              :type 'age-error)))
      (should (equal (cddr err)
                     '("no identity matched any of the recipients")))
      (should (string-match-p "^age: error: no identity matched"
                              (age-context-error-output context))))))

;;; age-stderr-test.el ends here
