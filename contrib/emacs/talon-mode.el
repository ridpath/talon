;;; talon-mode.el --- Major mode for TALON exploit development language

;; Copyright (C) 2026 TALON Project
;; Author: TALON Project
;; Keywords: languages, security, exploit
;; Version: 0.2.0

;;; Commentary:
;; Major mode for editing TALON exploit development scripts.
;; Provides syntax highlighting, indentation, and basic editing support.
;;
;; Builtin names, keywords, method names and block keys are generated from
;; src/builtins.rs (BUILTIN_NAMES, KEYWORDS, METHOD_NAMES, BLOCK_KEYS) and
;; lang.pest, so they track the interpreter.

;;; Code:

(defvar talon-mode-hook nil
  "Hook run when entering TALON mode.")

(defvar talon-mode-map
  (let ((map (make-sparse-keymap)))
    (define-key map "\C-j" 'newline-and-indent)
    map)
  "Keymap for TALON major mode.")

(defconst talon-keywords
  '("let" "const" "define" "function" "if" "elif" "else" "for" "in" "end"
    "return" "match" "case" "try" "catch" "async" "await" "struct" "import"
    "include" "parallel" "break" "continue" "then" "from" "and" "or" "not"
    "exploit")
  "TALON language keywords.")

(defconst talon-types
  '("int" "string" "bytes" "list" "map" "set" "bool" "any" "null")
  "TALON type names.")

(defconst talon-constants
  '("true" "false" "null")
  "TALON literal constants.")

(defconst talon-builtin-names
  '(
    "Elf"
    "Libc"
    "ROP"
    "__free_hook"
    "__malloc_hook"
    "__realloc_hook"
    "_io_list_all"
    "aes_padding_attack"
    "aggregate"
    "aimbot_calculate"
    "alloc"
    "alphanumeric"
    "analyze"
    "analyze_elf"
    "analyze_heap"
    "anticheat_detect"
    "args"
    "arp_packet"
    "asm"
    "asm_clean"
    "audio_hook"
    "auto_offset"
    "auto_re_pattern"
    "base64_decode"
    "base64_encode"
    "behavior_change"
    "bits"
    "bleichenbacher"
    "breakpoint"
    "build_chain"
    "build_leak_payload"
    "bytes"
    "cache_timing"
    "call"
    "can_inject"
    "canary_leak"
    "capstone"
    "cfg"
    "chain_checkpoint"
    "chain_get"
    "chain_rewind"
    "chain_save_state"
    "chain_set_debug"
    "chain_store"
    "check_kernel_protections"
    "checksec"
    "close"
    "connect"
    "connect_ssh"
    "connect_tcp"
    "constrain_alnum"
    "constrain_no_null"
    "constrain_range"
    "cop"
    "corpus_add"
    "coverage"
    "crash_dump_analyze"
    "crash_triage"
    "crashes_only_in_new"
    "crashes_only_in_old"
    "cyclic"
    "cyclic_find"
    "data_flow_trace"
    "debug_attach"
    "debug_continue"
    "debug_read_mem"
    "debug_read_reg"
    "debug_registers"
    "debug_step"
    "debug_write_mem"
    "debug_write_reg"
    "debugger_evasion"
    "diff"
    "direct"
    "directrop"
    "disasm"
    "dispatch"
    "dll_hide"
    "dll_inject"
    "dma_attack"
    "dma_buffer"
    "dns_query"
    "dns_resolve"
    "docker_escape"
    "download_file"
    "dx_hook"
    "eax"
    "ebp"
    "ebx"
    "ecx"
    "edi"
    "edx"
    "emulate"
    "enhex"
    "entity_iterate"
    "error_info"
    "error_kind"
    "esi"
    "esp"
    "esp_create"
    "ethernet"
    "exec"
    "exec_chain"
    "exec_parallel"
    "exec_retry"
    "execve"
    "explain"
    "exploit_chain_create"
    "exploit_search"
    "fastbin_attack"
    "fault_inject"
    "ffi_call"
    "find"
    "find_gadget"
    "find_gadgets"
    "firmware_unpack"
    "fit"
    "flag_search"
    "flag_submit"
    "flat"
    "flat_pack"
    "fmtstr_analyze"
    "fmtstr_dump"
    "fmtstr_find_offset"
    "fmtstr_got_overwrite"
    "fmtstr_leak"
    "fmtstr_leak_stack"
    "fmtstr_payload"
    "fmtstr_write"
    "free"
    "free_hook"
    "fuzz_target"
    "gadget_search"
    "game_packet_capture"
    "game_packet_decrypt"
    "game_packet_encrypt"
    "game_packet_inject"
    "game_server_emulate"
    "gdb_run"
    "generate_exploit"
    "generate_payload"
    "generic_info_leak"
    "get_shell"
    "get_symbol"
    "getuid"
    "ghidra_available"
    "ghidra_symbols"
    "got"
    "gzip_compress"
    "gzip_decompress"
    "hash_collision"
    "hash_crack"
    "heap_address_leak"
    "heap_feng_shui"
    "help"
    "hex"
    "hook_detect"
    "hook_restore"
    "house_of_apple"
    "house_of_force"
    "house_of_io"
    "house_of_orange"
    "house_of_spirit"
    "http_get"
    "http_post"
    "http_request"
    "hypercall_fuzz"
    "iam_escalate"
    "icmp_packet"
    "info"
    "inject_asm"
    "int"
    "interactive"
    "io_list_all"
    "ioctl"
    "ip_packet"
    "jit_exploit"
    "join"
    "jop"
    "js_spray"
    "jtag_dump"
    "kaslr_leak"
    "kernel_driver_status"
    "kernel_read"
    "kernel_version"
    "kernel_write"
    "key_validation"
    "kube_escape"
    "lag_exploit"
    "largebin_attack"
    "layout"
    "len"
    "libc"
    "libc_base_leak"
    "libc_identify"
    "libc_search"
    "libc_symbols"
    "load_library"
    "malloc_hook"
    "md5"
    "mem_alloc"
    "mem_free"
    "mem_protect"
    "mem_read"
    "mem_scan"
    "mem_write"
    "metadata_exploit"
    "metasploit"
    "mmap"
    "mmap_file"
    "mprotect"
    "mprotect_rwx"
    "mutate"
    "nested_escape"
    "network_proxy"
    "no_nulls"
    "nop_sled"
    "nt_syscall"
    "on_failure"
    "one_gadget"
    "onegadget"
    "open"
    "opengl_hook"
    "ord"
    "output_divergence"
    "p16"
    "p32"
    "p64"
    "p8"
    "pack16"
    "pack32"
    "pack64"
    "padding_oracle"
    "parallel_exploit"
    "parse_elf"
    "persist_install"
    "persist_remove"
    "pie_base_leak"
    "pivot"
    "plt"
    "pointer_chain"
    "pool_spray"
    "port_scan"
    "posix_call"
    "print"
    "process"
    "process_attach"
    "process_detach"
    "process_hide"
    "process_kill"
    "process_list"
    "process_modules"
    "process_resume"
    "process_suspend"
    "protocol_reverse"
    "pwn"
    "quick_pwn"
    "quick_rop"
    "quick_shell"
    "r10"
    "r11"
    "r12"
    "r13"
    "r14"
    "r15"
    "r8"
    "r9"
    "random_bytes"
    "random_int"
    "range"
    "rax"
    "rbp"
    "rbx"
    "rcx"
    "rdi"
    "rdx"
    "read"
    "read_phys"
    "realloc_hook"
    "recv"
    "recv_until"
    "recvall"
    "recvline"
    "recvn"
    "recvuntil"
    "reflective_load"
    "regex_find"
    "regex_replace"
    "remote"
    "render_overlay"
    "replace"
    "report"
    "require"
    "ret2csu"
    "ret2libc"
    "ret2syscall"
    "return_code_change"
    "rol"
    "rootkit_install"
    "rop"
    "rop_args"
    "rop_auto"
    "rop_build_chain"
    "rop_clear_cache"
    "rop_constraints"
    "rop_diff"
    "rop_explain"
    "rop_find"
    "rop_find_gadget"
    "rop_find_gadgets"
    "rop_got"
    "rop_info"
    "rop_list_gadgets"
    "rop_new"
    "rop_plt"
    "rop_require"
    "rop_ret2libc"
    "rop_ret2syscall"
    "rop_search"
    "rop_set_libc"
    "rop_shell"
    "rop_simulate"
    "rop_solve"
    "rop_stack"
    "rop_string"
    "rop_suggest"
    "rop_syscall"
    "ror"
    "rowhammer"
    "rsa_factorize"
    "rsi"
    "rsp"
    "rtos_exploit"
    "safe_linking"
    "sandbox_escape"
    "sanitizer_violations"
    "scope"
    "script_engine_hook"
    "search"
    "send"
    "sendafter"
    "sendline"
    "sendlineafter"
    "set_timeout"
    "sgx_attack"
    "sha1"
    "sha256"
    "sha512"
    "shader_inject"
    "shell"
    "shellcode"
    "shellcode_bind_tcp"
    "shellcode_encode"
    "shellcode_gen"
    "shellcode_list"
    "shellcode_reverse_tcp"
    "side_channel"
    "signature_obfuscate"
    "sigreturn"
    "simulate"
    "sleep"
    "smep_bypass"
    "solve"
    "split"
    "srop"
    "ssh_close"
    "ssh_connect"
    "ssh_download"
    "ssh_exec"
    "ssh_run"
    "ssh_shell"
    "ssh_upload"
    "stack"
    "stack_address_leak"
    "stack_pivot"
    "stackpivot"
    "stderr"
    "stdout"
    "stealth_read"
    "stealth_write"
    "str"
    "string"
    "strip"
    "suggest"
    "summary"
    "symbolic_solve"
    "symbolic_var"
    "syscall"
    "system"
    "taint"
    "tcache_key"
    "tcache_poisoning"
    "tcp_packet"
    "timestamp"
    "timing_attack"
    "timing_divergence"
    "tls_handshake"
    "token_steal"
    "trainer_create"
    "triggerbot"
    "trim"
    "type_confuse"
    "u16"
    "u32"
    "u64"
    "u8"
    "uaf_dom"
    "uart_exploit"
    "udp_packet"
    "unbits"
    "unhex"
    "unity_call_method"
    "unity_find_objects"
    "unity_get_component"
    "unity_mono_dump"
    "unpack16"
    "unpack32"
    "unpack64"
    "unpack8"
    "unreal_find_actors"
    "unreal_get_property"
    "unreal_process_event"
    "unreal_set_property"
    "unsorted_bin_attack"
    "url_decode"
    "url_encode"
    "verify"
    "virtio_exploit"
    "visibility_check"
    "vtable_hook"
    "vtable_restore"
    "vulkan_hook"
    "weak_keys"
    "web_scan"
    "win32"
    "world_to_screen"
    "write"
    "write_phys"
    "xor"
    "zlib_compress"
    "zlib_decompress")
  "TALON builtin function names (from BUILTIN_NAMES).")

(defconst talon-method-names
  '(
    "address"
    "base"
    "base_addr"
    "build_id"
    "bss_addr"
    "bss_size"
    "got"
    "name"
    "one_gadgets"
    "one_gadgets_note"
    "path"
    "plt"
    "strings"
    "symbols"
    "sym"
    "version"
    "nx"
    "pie"
    "canary"
    "relro"
    "arch"
    "bits"
    "gadget_count"
    "gadgets"
    "id"
    "pid"
    "host"
    "port"
    "binary"
    "type"
    "solve"
    "call"
    "shell"
    "execve"
    "info"
    "summary"
    "require"
    "explain"
    "suggest"
    "simulate"
    "verify"
    "stack"
    "layout"
    "diff"
    "args"
    "syscall"
    "string"
    "build_chain"
    "find_gadget"
    "find_gadgets"
    "search"
    "identify"
    "bss")
  "TALON object method names (available after a dot).")

(defconst talon-block-keys
  '(
    "goal"
    "leak"
    "libc"
    "base"
    "offset"
    "shellcode"
    "constraints"
    "align"
    "target")
  "Keys accepted inside an exploit block.")

(defconst talon-font-lock-keywords
  (list
   (cons (regexp-opt talon-keywords 'symbols) 'font-lock-keyword-face)
   (cons (regexp-opt talon-types 'symbols) 'font-lock-type-face)
   (cons (regexp-opt talon-constants 'symbols) 'font-lock-constant-face)
   (cons (regexp-opt talon-builtin-names 'symbols) 'font-lock-function-name-face)
   (cons (regexp-opt talon-method-names 'symbols) 'font-lock-function-name-face)
   (cons (regexp-opt talon-block-keys 'symbols) 'font-lock-constant-face)
   ;; numbers
   '("\\_<0x[0-9a-fA-F]+\\_>" . font-lock-constant-face)
   '("\\_<0b[01]+\\_>" . font-lock-constant-face)
   '("\\_<[0-9]+\\_>" . font-lock-constant-face)
   ;; hash comments (but not the #{...} set literal)
   '("#[^{].*$" . font-lock-comment-face)
   ;; operators
   '("\\(\\.\\.\\.\\|\\.\\.\\||>\\|[+\\-*/%=<>!&|^~]\\)" . font-lock-operator-face))
  "Keyword highlighting specification for `talon-mode'.")

;; Syntax table
(defvar talon-mode-syntax-table
  (let ((st (make-syntax-table)))
    ;; C-style comments
    (modify-syntax-entry ?/ ". 124b" st)
    (modify-syntax-entry ?* ". 23" st)
    (modify-syntax-entry ?\n "> b" st)
    ;; Strings
    (modify-syntax-entry ?\" "\"" st)
    (modify-syntax-entry ?\' "\"" st)
    ;; Underscores are part of words
    (modify-syntax-entry ?_ "w" st)
    st)
  "Syntax table for `talon-mode'.")

;; Indentation
(defun talon-indent-line ()
  "Indent current line as TALON code."
  (interactive)
  (beginning-of-line)
  (if (bobp)
      (indent-line-to 0)
    (let ((not-indented t) cur-indent)
      (if (looking-at "^[ \t]*end\\>")
          (progn
            (save-excursion
              (forward-line -1)
              (setq cur-indent (- (current-indentation) 2)))
            (if (< cur-indent 0)
                (setq cur-indent 0)))
        (save-excursion
          (while not-indented
            (forward-line -1)
            (if (looking-at "^[ \t]*end\\>")
                (progn
                  (setq cur-indent (current-indentation))
                  (setq not-indented nil))
              (if (looking-at "^[ \t]*\\(define\\|function\\|macro\\|struct\\|if\\|elif\\|else\\|for\\|while\\|match\\|case\\|try\\|catch\\|parallel\\|exploit\\)\\>")
                  (progn
                    (setq cur-indent (+ (current-indentation) 2))
                    (setq not-indented nil))
                (if (bobp)
                    (setq not-indented nil)))))))
      (if cur-indent
          (indent-line-to cur-indent)
        (indent-line-to 0)))))

;; Mode definition
;;;###autoload
(define-derived-mode talon-mode prog-mode "TALON"
  "Major mode for editing TALON exploit development scripts."
  :syntax-table talon-mode-syntax-table
  (setq-local comment-start "// ")
  (setq-local comment-end "")
  (setq-local font-lock-defaults '(talon-font-lock-keywords))
  (setq-local font-lock-keywords-case-fold-search nil)
  (setq-local indent-line-function 'talon-indent-line)
  (setq-local tab-width 2)
  (setq-local indent-tabs-mode nil))

;; Associate .tal and .talon files with talon-mode
;;;###autoload
(add-to-list 'auto-mode-alist '("\\.tal\\'" . talon-mode))
;;;###autoload
(add-to-list 'auto-mode-alist '("\\.talon\\'" . talon-mode))

(provide 'talon-mode)
;;; talon-mode.el ends here