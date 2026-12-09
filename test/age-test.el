;;; age-test.el --- Tests for age.el -*- lexical-binding: t; -*-

(require 'ert)

(ert-deftest age-saved-customize-mode ()
  (load "age-autoloads")
  (should-not (featurep 'age))
  (should (autoloadp (symbol-function 'age-encryption-mode)))

  (custom-set-variables '(age-encryption-mode t))
  (should (bound-and-true-p age-encryption-mode))
  (should (memq age-file-handler file-name-handler-alist))
  (should (memq #'age-file-find-file-hook find-file-hook))
  (should (memq age-file-auto-mode-alist-entry auto-mode-alist))

  (custom-set-variables '(age-encryption-mode nil))
  (should-not age-encryption-mode)
  (should-not (memq age-file-handler file-name-handler-alist))
  (should-not (memq #'age-file-find-file-hook find-file-hook))
  (should-not (memq age-file-auto-mode-alist-entry auto-mode-alist)))
