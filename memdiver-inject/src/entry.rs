//! Entry stubs for the manual-map loader.
//!
//! The i686 stub is a byte-for-byte port of the Grimoire injector's
//! `build_entry_stub`; the x64 stub is the recorded PE32+ extension with the
//! same context semantics and stage numbering (`docs/inject-design.md`
//! section 4). Both are pure byte builders, host-testable everywhere.

/// Builds the i686 entry stub (the source's `build_entry_stub`, verbatim).
///
/// Context layout (u32 slots at `context_address = stub + 0x80`, path at
/// `stub + 0x100`): `[image_base, entry, callbacks, path, result,
/// tls_alloc, tls_index_slot]`. The `result` slot doubles as the stage
/// marker (1..=4) during execution and as the `DllMain` return afterwards.
pub fn build_entry_stub() -> Vec<u8> {
    // Three prologue pushes move the thread argument from entry ESP+4 to
    // current ESP+16. Reading ESP+12 here caused the first live crash.
    let mut code = vec![0x55, 0x89, 0xe5, 0x53, 0x56, 0x8b, 0x5c, 0x24, 0x10];
    set_result(&mut code, 1);
    code.extend([0x8b, 0x43, 0x14, 0x85, 0xc0]);
    let no_tls = jump(&mut code, 0x74);
    code.extend([0xff, 0xd0, 0x83, 0xf8, 0xff]);
    let tls_failed = jump(&mut code, 0x74);
    code.extend([0x8b, 0x4b, 0x18, 0x89, 0x01]);
    let callbacks = code.len();
    patch_jump(&mut code, no_tls, callbacks);
    set_result(&mut code, 2);
    code.extend([0x8b, 0x73, 0x08, 0x85, 0xf6]);
    let no_callbacks = jump(&mut code, 0x74);
    let callback_loop = code.len();
    set_result(&mut code, 3);
    code.extend([0x8b, 0x06, 0x85, 0xc0]);
    let callbacks_done = jump(&mut code, 0x74);
    code.extend([0x6a, 0x00, 0x6a, 1, 0xff, 0x33, 0xff, 0xd0]);
    code.extend([0x83, 0xc6, 0x04]);
    let repeat = jump(&mut code, 0xeb);
    patch_jump(&mut code, repeat, callback_loop);
    let entry = code.len();
    patch_jump(&mut code, no_callbacks, entry);
    patch_jump(&mut code, callbacks_done, entry);
    set_result(&mut code, 4);
    code.extend([0xff, 0x73, 0x0c, 0x6a, 1, 0xff, 0x33]);
    code.extend([0x8b, 0x43, 0x04, 0xff, 0xd0, 0x89, 0x43, 0x10]);
    let succeeded = jump(&mut code, 0xeb);
    let failed = code.len();
    patch_jump(&mut code, tls_failed, failed);
    code.extend([0xc7, 0x43, 0x10, 0, 0, 0, 0, 0x31, 0xc0]);
    let finished = code.len();
    patch_jump(&mut code, succeeded, finished);
    code.extend([0x5e, 0x5b, 0x5d, 0xc2, 0x04, 0x00]);
    code
}

/// Builds the x64 entry stub (PE32+ extension of the i686 stub).
///
/// Context layout (u64 slots at `context_address = stub + 0x100`, path at
/// `stub + 0x140`): `[image_base, entry, callbacks, path, result,
/// tls_alloc, tls_index_slot]`, same order and stage numbering as the i686
/// stub. Calls use the Microsoft x64 ABI (RCX/RDX/R8, 32-byte shadow space);
/// RBX and RSI are preserved.
pub fn build_entry_stub_x64() -> Vec<u8> {
    let mut code = Vec::new();
    code.extend([0x53]); // push rbx
    code.extend([0x56]); // push rsi
    code.extend([0x48, 0x83, 0xec, 0x28]); // sub rsp, 0x28 (shadow space)
    code.extend([0x48, 0x89, 0xcb]); // mov rbx, rcx (context)
    set_result64(&mut code, 1);
    code.extend([0x48, 0x8b, 0x43, 0x28]); // mov rax, [rbx+0x28] (tls_alloc)
    code.extend([0x48, 0x85, 0xc0]); // test rax, rax
    let no_tls = jump(&mut code, 0x74);
    code.extend([0xff, 0xd0]); // call rax (TlsAlloc)
    code.extend([0x83, 0xf8, 0xff]); // cmp eax, -1
    let tls_failed = jump(&mut code, 0x74);
    code.extend([0x48, 0x8b, 0x4b, 0x30]); // mov rcx, [rbx+0x30] (index slot)
    code.extend([0x89, 0x01]); // mov [rcx], eax
    let callbacks = code.len();
    patch_jump(&mut code, no_tls, callbacks);
    set_result64(&mut code, 2);
    code.extend([0x48, 0x8b, 0x73, 0x10]); // mov rsi, [rbx+0x10] (callbacks)
    code.extend([0x48, 0x85, 0xf6]); // test rsi, rsi
    let no_callbacks = jump(&mut code, 0x74);
    let callback_loop = code.len();
    set_result64(&mut code, 3);
    code.extend([0x48, 0x8b, 0x06]); // mov rax, [rsi]
    code.extend([0x48, 0x85, 0xc0]); // test rax, rax
    let callbacks_done = jump(&mut code, 0x74);
    code.extend([0x48, 0x8b, 0x0b]); // mov rcx, [rbx] (image base)
    code.extend([0xba, 0x01, 0x00, 0x00, 0x00]); // mov edx, 1 (DLL_PROCESS_ATTACH)
    code.extend([0x45, 0x31, 0xc0]); // xor r8d, r8d (reserved = 0)
    code.extend([0xff, 0xd0]); // call rax (TLS callback)
    code.extend([0x48, 0x83, 0xc6, 0x08]); // add rsi, 8
    let repeat = jump(&mut code, 0xeb);
    patch_jump(&mut code, repeat, callback_loop);
    let entry = code.len();
    patch_jump(&mut code, no_callbacks, entry);
    patch_jump(&mut code, callbacks_done, entry);
    set_result64(&mut code, 4);
    code.extend([0x48, 0x8b, 0x0b]); // mov rcx, [rbx] (image base)
    code.extend([0xba, 0x01, 0x00, 0x00, 0x00]); // mov edx, 1 (DLL_PROCESS_ATTACH)
    code.extend([0x4c, 0x8b, 0x43, 0x18]); // mov r8, [rbx+0x18] (path)
    code.extend([0x48, 0x8b, 0x43, 0x08]); // mov rax, [rbx+0x08] (entry)
    code.extend([0xff, 0xd0]); // call rax (DllMain)
    code.extend([0x48, 0x89, 0x43, 0x20]); // mov [rbx+0x20], rax (result)
    let succeeded = jump(&mut code, 0xeb);
    let failed = code.len();
    patch_jump(&mut code, tls_failed, failed);
    set_result64(&mut code, 0);
    code.extend([0x31, 0xc0]); // xor eax, eax
    let finished = code.len();
    patch_jump(&mut code, succeeded, finished);
    code.extend([0x48, 0x83, 0xc4, 0x28]); // add rsp, 0x28
    code.extend([0x5e]); // pop rsi
    code.extend([0x5b]); // pop rbx
    code.extend([0xc3]); // ret
    code
}

/// `mov dword [ebx + 0x10], value` (the i686 result/stage slot).
fn set_result(code: &mut Vec<u8>, value: u32) {
    code.extend([0xc7, 0x43, 0x10]);
    code.extend(value.to_le_bytes());
}

/// `mov qword [rbx + 0x20], value` (the x64 result/stage slot).
fn set_result64(code: &mut Vec<u8>, value: u32) {
    code.extend([0x48, 0xc7, 0x43, 0x20]);
    code.extend(value.to_le_bytes());
}

/// Emits a short jump with a placeholder operand and returns its position.
fn jump(code: &mut Vec<u8>, opcode: u8) -> usize {
    code.extend([opcode, 0]);
    code.len() - 1
}

/// Patches a short jump operand to land on `target`.
fn patch_jump(code: &mut [u8], operand: usize, target: usize) {
    let delta = target as isize - (operand as isize + 1);
    code[operand] = (delta as i8) as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entry_stub_is_bounded_i686_machine_code() {
        let code = build_entry_stub();
        assert!(code.len() < 0x80);
        assert_eq!(
            &code[code.len() - 6..],
            &[0x5e, 0x5b, 0x5d, 0xc2, 0x04, 0x00]
        );
        // Three prologue pushes move the thread argument from entry ESP+4 to
        // current ESP+16. Reading ESP+12 here caused the first live crash.
        assert_eq!(&code[5..9], &[0x8b, 0x5c, 0x24, 0x10]);
    }

    #[test]
    fn x64_entry_stub_is_bounded_and_restores_everything() {
        let code = build_entry_stub_x64();
        assert!(code.len() < 0x100);
        assert_eq!(&code[..2], &[0x53, 0x56]); // push rbx; push rsi
        assert_eq!(
            &code[code.len() - 7..],
            &[0x48, 0x83, 0xc4, 0x28, 0x5e, 0x5b, 0xc3]
        );
        // The result slot is [rbx+0x20] and the final DllMain result lands
        // there before the epilogue.
        assert!(
            code.windows(4)
                .any(|bytes| bytes == [0x48, 0x89, 0x43, 0x20])
        );
        // Stage markers use the same numbering as the i686 stub.
        for stage in [1_u32, 2, 3, 4] {
            let slot = stage.to_le_bytes();
            let marker = [0x48, 0xc7, 0x43, 0x20, slot[0], slot[1], slot[2], slot[3]];
            assert!(
                code.windows(8).any(|bytes| bytes == marker),
                "missing stage marker {stage}"
            );
        }
    }
}
