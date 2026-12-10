" Vim syntax file for TALON exploit development language
" Language: TALON
" Maintainer: TALON Project
" Latest Revision: 2026-12-09
"
" Builtin names and keywords are generated from src/builtins.rs (BUILTIN_NAMES,
" KEYWORDS, METHOD_NAMES, BLOCK_KEYS) and lang.pest.

if exists("b:current_syntax")
  finish
endif

" Control flow and block keywords
syn keyword talonKeyword if elif else end for in while match case try catch break continue return then

" Declarations
syn keyword talonKeyword let const define function macro struct import include from async await parallel exploit

" Logical operators
syn keyword talonOperatorWord and or not

" Types
syn keyword talonType int string bytes list map set bool any null

" Constants
syn keyword talonConstant true false null

" Builtin functions
syn keyword talonBuiltin Elf Libc ROP __free_hook __malloc_hook __realloc_hook _io_list_all aes_padding_attack aggregate aimbot_calculate
syn keyword talonBuiltin alloc alphanumeric analyze analyze_elf analyze_heap anticheat_detect args arp_packet asm asm_clean
syn keyword talonBuiltin audio_hook auto_offset auto_re_pattern base64_decode base64_encode behavior_change bits bleichenbacher breakpoint build_chain
syn keyword talonBuiltin build_leak_payload bytes cache_timing call can_inject canary_leak capstone cfg chain_checkpoint chain_get
syn keyword talonBuiltin chain_rewind chain_save_state chain_set_debug chain_store check_kernel_protections checksec close connect connect_ssh connect_tcp
syn keyword talonBuiltin constrain_alnum constrain_no_null constrain_range cop corpus_add coverage crash_dump_analyze crash_triage crashes_only_in_new crashes_only_in_old
syn keyword talonBuiltin cyclic cyclic_find data_flow_trace debug_attach debug_continue debug_read_mem debug_read_reg debug_registers debug_step debug_write_mem
syn keyword talonBuiltin debug_write_reg debugger_evasion diff direct directrop disasm dispatch dll_hide dll_inject dma_attack
syn keyword talonBuiltin dma_buffer dns_query dns_resolve docker_escape download_file dx_hook eax ebp ebx ecx
syn keyword talonBuiltin edi edx emulate enhex entity_iterate error_info error_kind esi esp esp_create
syn keyword talonBuiltin ethernet exec exec_chain exec_parallel exec_retry execve explain exploit_chain_create exploit_search fastbin_attack
syn keyword talonBuiltin fault_inject ffi_call find find_gadget find_gadgets firmware_unpack fit flag_search flag_submit flat
syn keyword talonBuiltin flat_pack fmtstr_analyze fmtstr_dump fmtstr_find_offset fmtstr_got_overwrite fmtstr_leak fmtstr_leak_stack fmtstr_payload fmtstr_write free
syn keyword talonBuiltin free_hook fuzz_target gadget_search game_packet_capture game_packet_decrypt game_packet_encrypt game_packet_inject game_server_emulate gdb_run generate_exploit
syn keyword talonBuiltin generate_payload generic_info_leak get_shell get_symbol getuid ghidra_available ghidra_symbols got gzip_compress gzip_decompress
syn keyword talonBuiltin hash_collision hash_crack heap_address_leak heap_feng_shui help hex hook_detect hook_restore house_of_apple house_of_force
syn keyword talonBuiltin house_of_io house_of_orange house_of_spirit http_get http_post http_request hypercall_fuzz iam_escalate icmp_packet info
syn keyword talonBuiltin inject_asm int interactive io_list_all ioctl ip_packet jit_exploit join jop js_spray
syn keyword talonBuiltin jtag_dump kaslr_leak kernel_driver_status kernel_read kernel_version kernel_write key_validation kube_escape lag_exploit largebin_attack
syn keyword talonBuiltin layout len libc libc_base_leak libc_identify libc_search libc_symbols load_library malloc_hook md5
syn keyword talonBuiltin mem_alloc mem_free mem_protect mem_read mem_scan mem_write metadata_exploit metasploit mmap mmap_file
syn keyword talonBuiltin mprotect mprotect_rwx mutate nested_escape network_proxy no_nulls nop_sled nt_syscall on_failure one_gadget
syn keyword talonBuiltin onegadget open opengl_hook ord output_divergence p16 p32 p64 p8 pack16
syn keyword talonBuiltin pack32 pack64 padding_oracle parallel_exploit parse_elf persist_install persist_remove pie_base_leak pivot plt
syn keyword talonBuiltin pointer_chain pool_spray port_scan posix_call print process process_attach process_detach process_hide process_kill
syn keyword talonBuiltin process_list process_modules process_resume process_suspend protocol_reverse pwn quick_pwn quick_rop quick_shell r10
syn keyword talonBuiltin r11 r12 r13 r14 r15 r8 r9 random_bytes random_int range
syn keyword talonBuiltin rax rbp rbx rcx rdi rdx read read_phys realloc_hook recv
syn keyword talonBuiltin recv_until recvall recvline recvn recvuntil reflective_load regex_find regex_replace remote render_overlay
syn keyword talonBuiltin replace report require ret2csu ret2libc ret2syscall return_code_change rol rootkit_install rop
syn keyword talonBuiltin rop_args rop_auto rop_build_chain rop_clear_cache rop_constraints rop_diff rop_explain rop_find rop_find_gadget rop_find_gadgets
syn keyword talonBuiltin rop_got rop_info rop_list_gadgets rop_new rop_plt rop_require rop_ret2libc rop_ret2syscall rop_search rop_set_libc
syn keyword talonBuiltin rop_shell rop_simulate rop_solve rop_stack rop_string rop_suggest rop_syscall ror rowhammer rsa_factorize
syn keyword talonBuiltin rsi rsp rtos_exploit safe_linking sandbox_escape sanitizer_violations scope script_engine_hook search send
syn keyword talonBuiltin sendafter sendline sendlineafter set_timeout sgx_attack sha1 sha256 sha512 shader_inject shell
syn keyword talonBuiltin shellcode shellcode_bind_tcp shellcode_encode shellcode_gen shellcode_list shellcode_reverse_tcp side_channel signature_obfuscate sigreturn simulate
syn keyword talonBuiltin sleep smep_bypass solve split srop ssh_close ssh_connect ssh_download ssh_exec ssh_run
syn keyword talonBuiltin ssh_shell ssh_upload stack stack_address_leak stack_pivot stackpivot stderr stdout stealth_read stealth_write
syn keyword talonBuiltin str string strip suggest summary symbolic_solve symbolic_var syscall system taint
syn keyword talonBuiltin tcache_key tcache_poisoning tcp_packet timestamp timing_attack timing_divergence tls_handshake token_steal trainer_create triggerbot
syn keyword talonBuiltin trim type_confuse u16 u32 u64 u8 uaf_dom uart_exploit udp_packet unbits
syn keyword talonBuiltin unhex unity_call_method unity_find_objects unity_get_component unity_mono_dump unpack16 unpack32 unpack64 unpack8 unreal_find_actors
syn keyword talonBuiltin unreal_get_property unreal_process_event unreal_set_property unsorted_bin_attack url_decode url_encode verify virtio_exploit visibility_check vtable_hook
syn keyword talonBuiltin vtable_restore vulkan_hook weak_keys web_scan win32 world_to_screen write write_phys xor zlib_compress
syn keyword talonBuiltin zlib_decompress

" Object methods (after a dot)
syn keyword talonMember address base base_addr build_id bss_addr bss_size got name one_gadgets one_gadgets_note path plt
syn keyword talonMember strings symbols sym version nx pie canary relro arch bits gadget_count gadgets
syn keyword talonMember id pid host port binary type solve call shell execve info summary
syn keyword talonMember require explain suggest simulate verify stack layout diff args syscall string build_chain
syn keyword talonMember find_gadget find_gadgets search identify bss

" Exploit block keys
syn keyword talonBlockKey goal leak libc base offset shellcode constraints align target

" Numbers
syn match talonNumber '\<\d\+\>'
syn match talonNumber '\<0x[0-9a-fA-F]\+\>'
syn match talonNumber '\<0b[01]\+\>'
syn match talonNumber '\<\d\+\.\d\+\>'

" Byte literal prefix (b"..." / hex"...")
syn match talonBytesType '\c\v(b|hex)(")@='

" Strings
syn region talonString start='"' end='"' skip='\\"' contains=talonEscape
syn region talonString start="'" end="'" skip="\\'" contains=talonEscape
syn region talonString start='"""' end='"""' contains=talonEscape
syn match talonEscape '\\[nrt\\"xuf]' contained

" Comments
syn match talonComment '//.*$'
syn match talonComment '#[^{].*$'
syn region talonComment start='/\*' end='\*/'

" Operators
syn match talonOperator '[+\-*/%=<>!&|^~]'
syn match talonOperator '\.\.\.'
syn match talonOperator '\.\.'
syn match talonOperator '|>'

" Highlighting
hi def link talonKeyword Keyword
hi def link talonOperatorWord Operator
hi def link talonType Type
hi def link talonConstant Constant
hi def link talonBuiltin Function
hi def link talonMember Identifier
hi def link talonBlockKey Constant
hi def link talonNumber Number
hi def link talonString String
hi def link talonEscape SpecialChar
hi def link talonComment Comment
hi def link talonOperator Operator
hi def link talonBytesType Type

let b:current_syntax = "talon"