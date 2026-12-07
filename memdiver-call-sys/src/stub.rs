//! Generated remote-call stubs for Windows.
//!
//! The stub is written into a remote readable/writable page, patched with the
//! argument values, the result address, and (optionally) a direct call
//! displacement, then made read/execute. It is deliberately generated as
//! bytes rather than copied from a compiled function: relocating compiled code
//! is not a valid stub strategy.

#[cfg(any(target_arch = "x86", test))]
use crate::types::Float;
#[cfg(any(target_arch = "x86_64", test))]
use crate::win64_args::MAX_POSITIONS;
#[cfg(any(target_arch = "x86", test))]
use crate::x86_args::{MAX_STACK_SLOTS, X86Layout};

/// How a `x86_64` stub uses the vector registers.
#[cfg(any(target_arch = "x86_64", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VectorUse {
    /// Load `XMM0`-`XMM3` with arguments 0-3 as well. The Microsoft x64
    /// convention reads a floating-point argument from the vector register
    /// of its position and an integer one from the general register, so
    /// loading both serves either.
    pub(crate) arguments: bool,
    /// Store `XMM0` instead of `RAX` as the result.
    pub(crate) result: bool,
}

/// A generated stub and the encoding chosen for its call instruction.
#[derive(Debug)]
pub(crate) struct GeneratedStub {
    /// Machine code to place at the stub address.
    pub(crate) bytes: Vec<u8>,
    /// Whether the function is reached with a direct `call rel32`.
    #[cfg(test)]
    pub(crate) direct_call: bool,
}

/// Builds the Windows `x86_64` stub.
///
/// Layout, in order:
///
/// ```text
/// sub rsp, 0x38
/// mov rcx, arg0
/// mov rdx, arg1
/// mov r8,  arg2
/// mov r9,  arg3
/// mov rax, arg4 ; mov [rsp+0x20], rax
/// mov rax, arg5 ; mov [rsp+0x28], rax
/// [mov rax, arg6 ; mov [rsp+0x30], rax]    ; a seventh position
/// [movq xmm0, rcx ; movq xmm1, rdx ; movq xmm2, r8 ; movq xmm3, r9]
/// xor eax, eax                 ; AL = 0 vector registers (variadic ABI)
/// <call the function: E8 rel32 or mov r11, imm64; call r11>
/// [movq rax, xmm0]             ; a floating-point result
/// mov [result], rax
/// mov rcx, result+8 ; mov qword [rcx], 1
/// xor eax, eax
/// add rsp, 0x38
/// ret
/// ```
///
/// `args` are the convention's positions: up to six arguments and the
/// hidden pointer of a struct returned in memory. `0x38` bytes hold the
/// shadow space and three stack positions and keep `RSP` 16-byte aligned at
/// the call.
///
/// `result` must point to a zeroed 16-byte block in a writable remote
/// allocation that is separate from the stub page.
#[cfg(any(target_arch = "x86_64", test))]
pub(crate) fn build_x64(
    stub_address: u64,
    function: u64,
    result: u64,
    args: &[u64],
    vectors: VectorUse,
) -> GeneratedStub {
    debug_assert!(args.len() <= MAX_POSITIONS);

    let mut bytes = Vec::with_capacity(128);
    // endbr64: a no-op without CET-IBT, and a valid indirect-branch target
    // when the stub is entered as the thread start routine.
    bytes.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]);
    // sub rsp, 0x38 — shadow space, three stack slots, 16-byte alignment.
    bytes.extend_from_slice(&[0x48, 0x83, 0xEC, 0x38]);

    mov_imm64(&mut bytes, 0x48, 0xB9, argument(args, 0)); // rcx
    mov_imm64(&mut bytes, 0x48, 0xBA, argument(args, 1)); // rdx
    mov_imm64(&mut bytes, 0x49, 0xB8, argument(args, 2)); // r8
    mov_imm64(&mut bytes, 0x49, 0xB9, argument(args, 3)); // r9
    mov_imm64(&mut bytes, 0x48, 0xB8, argument(args, 4)); // rax
    bytes.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp+0x20], rax
    mov_imm64(&mut bytes, 0x48, 0xB8, argument(args, 5)); // rax
    bytes.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x28]); // mov [rsp+0x28], rax
    if args.len() > 6 {
        mov_imm64(&mut bytes, 0x48, 0xB8, argument(args, 6)); // rax
        bytes.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x30]); // mov [rsp+0x30], rax
    }
    if vectors.arguments {
        bytes.extend_from_slice(&[0x66, 0x48, 0x0F, 0x6E, 0xC1]); // movq xmm0, rcx
        bytes.extend_from_slice(&[0x66, 0x48, 0x0F, 0x6E, 0xCA]); // movq xmm1, rdx
        bytes.extend_from_slice(&[0x66, 0x49, 0x0F, 0x6E, 0xD0]); // movq xmm2, r8
        bytes.extend_from_slice(&[0x66, 0x49, 0x0F, 0x6E, 0xD9]); // movq xmm3, r9
    }

    // AL holds the number of vector registers used for a variadic callee; a
    // non-variadic call does not care, and zero is the safe value. RAX is
    // zeroed before the call; the indirect target goes through R11 instead.
    bytes.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax

    // The call. A direct relocation is not subject to Control Flow Guard and
    // keeps CET-IBT out of the picture; use it whenever the stub is within
    // +/-2 GiB of the function.
    let call_offset = bytes.len();
    let next = stub_address
        .wrapping_add(call_offset as u64)
        .wrapping_add(5);
    let direct = relative_64(next, function);
    match direct {
        Some(rel32) => {
            bytes.push(0xE8);
            bytes.extend_from_slice(&rel32.to_le_bytes());
        }
        None => {
            mov_imm64(&mut bytes, 0x49, 0xBB, function); // mov r11, function
            bytes.extend_from_slice(&[0x41, 0xFF, 0xD3]); // call r11
        }
    }

    if vectors.result {
        bytes.extend_from_slice(&[0x66, 0x48, 0x0F, 0x7E, 0xC0]); // movq rax, xmm0
    }
    // mov [result], rax — 64-bit absolute store.
    bytes.extend_from_slice(&[0x48, 0xA3]);
    bytes.extend_from_slice(&result.to_le_bytes());
    // Completion flag, written after the result so a reader that observes the
    // flag also observes the result. The block starts zeroed, so a missing
    // flag means the function did not return through the stub.
    mov_imm64(&mut bytes, 0x48, 0xB9, result.wrapping_add(8)); // rcx
    bytes.extend_from_slice(&[0x48, 0xC7, 0x01, 0x01, 0x00, 0x00, 0x00]); // mov [rcx], 1

    // Thread exit code zero.
    bytes.extend_from_slice(&[0x31, 0xC0]); // xor eax, eax
    bytes.extend_from_slice(&[0x48, 0x83, 0xC4, 0x38]); // add rsp, 0x38
    bytes.push(0xC3); // ret

    GeneratedStub {
        bytes,
        #[cfg(test)]
        direct_call: direct.is_some(),
    }
}

/// Builds the Windows `x86` stub.
///
/// The stub preserves the thread entry frame in `EBP`, aligns `ESP`, writes the
/// stack arguments into a reserved, 16-byte-aligned argument area, loads the
/// register arguments for `thiscall`/`fastcall`, calls the function, stores
/// `EDX:EAX` (the 64-bit integer return), sets the completion flag, and
/// returns with `ret 4` because the thread start routine is `stdcall`. A
/// floating-point result is popped from `ST0` with `fstp` and moved into
/// `EDX:EAX` first, which also leaves the x87 stack empty.
///
/// `result` must point to a zeroed 16-byte block in a writable remote
/// allocation that is separate from the stub page.
#[cfg(any(target_arch = "x86", test))]
pub(crate) fn build_x86(
    stub_address: u32,
    function: u32,
    result: u32,
    layout: &X86Layout,
    float_result: Option<Float>,
) -> GeneratedStub {
    debug_assert!(layout.stack().len() <= MAX_STACK_SLOTS);

    let mut bytes = Vec::with_capacity(96 + 11 * layout.stack().len());
    // endbr32: a no-op without CET-IBT.
    bytes.extend_from_slice(&[0xF3, 0x0F, 0x1E, 0xFB]);
    // push ebp; mov ebp, esp; and esp, -16
    bytes.extend_from_slice(&[0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0]);

    // Reserve a 16-byte-aligned argument area. `and esp, -16` already
    // aligned ESP, so a multiple-of-16 reservation keeps it aligned.
    let stack_bytes = layout.stack().len() * 4;
    let reservation = (stack_bytes + 15) & !15;
    if reservation > 0x7F {
        bytes.extend_from_slice(&[0x81, 0xEC]); // sub esp, imm32
        bytes.extend_from_slice(&(reservation as u32).to_le_bytes());
    } else if reservation > 0 {
        bytes.extend_from_slice(&[0x83, 0xEC, reservation as u8]); // sub esp, imm8
    }
    for (index, value) in layout.stack().iter().enumerate() {
        let offset = index * 4;
        if offset > 0x7F {
            // mov dword ptr [esp + disp32], imm32
            bytes.extend_from_slice(&[0xC7, 0x84, 0x24]);
            bytes.extend_from_slice(&(offset as u32).to_le_bytes());
        } else {
            // mov dword ptr [esp + disp8], imm32
            bytes.extend_from_slice(&[0xC7, 0x44, 0x24, offset as u8]);
        }
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    if let Some(value) = layout.ecx {
        bytes.push(0xB9); // mov ecx, imm32
        bytes.extend_from_slice(&value.to_le_bytes());
    }
    if let Some(value) = layout.edx {
        bytes.push(0xBA); // mov edx, imm32
        bytes.extend_from_slice(&value.to_le_bytes());
    }

    let call_offset = bytes.len();
    let next = stub_address.wrapping_add((call_offset as u32).wrapping_add(5));
    let direct = relative_32(next, function);
    match direct {
        Some(rel32) => {
            bytes.push(0xE8);
            bytes.extend_from_slice(&rel32.to_le_bytes());
        }
        None => {
            bytes.push(0xB8); // mov eax, function
            bytes.extend_from_slice(&function.to_le_bytes());
            bytes.extend_from_slice(&[0xFF, 0xD0]); // call eax
        }
    }

    match float_result {
        // sub esp, 8 ; fstp qword [esp] ; pop eax ; pop edx
        Some(Float::F64) => {
            bytes.extend_from_slice(&[0x83, 0xEC, 0x08, 0xDD, 0x1C, 0x24, 0x58, 0x5A]);
        }
        // sub esp, 4 ; fstp dword [esp] ; pop eax ; xor edx, edx
        Some(Float::F32) => {
            bytes.extend_from_slice(&[0x83, 0xEC, 0x04, 0xD9, 0x1C, 0x24, 0x58, 0x31, 0xD2]);
        }
        None => {}
    }

    // mov [result], eax ; mov [result+4], edx
    bytes.push(0xA3);
    bytes.extend_from_slice(&result.to_le_bytes());
    bytes.extend_from_slice(&[0x89, 0x15]);
    bytes.extend_from_slice(&result.wrapping_add(4).to_le_bytes());
    // mov dword [result+8], 1
    bytes.extend_from_slice(&[0xC7, 0x05]);
    bytes.extend_from_slice(&result.wrapping_add(8).to_le_bytes());
    bytes.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);

    // xor eax, eax ; mov esp, ebp ; pop ebp ; ret 4
    bytes.extend_from_slice(&[0x31, 0xC0, 0x89, 0xEC, 0x5D, 0xC2, 0x04, 0x00]);

    GeneratedStub {
        bytes,
        #[cfg(test)]
        direct_call: direct.is_some(),
    }
}

#[cfg(any(target_arch = "x86_64", test))]
fn argument<T: Copy + Default>(args: &[T], index: usize) -> T {
    args.get(index).copied().unwrap_or_default()
}

#[cfg(any(target_arch = "x86_64", test))]
fn mov_imm64(bytes: &mut Vec<u8>, rex: u8, opcode: u8, value: u64) {
    bytes.push(rex);
    bytes.push(opcode);
    bytes.extend_from_slice(&value.to_le_bytes());
}

#[cfg(any(target_arch = "x86_64", test))]
fn relative_64(next: u64, target: u64) -> Option<i32> {
    let delta = i128::from(target) - i128::from(next);
    i32::try_from(delta).ok()
}

#[cfg(any(target_arch = "x86", test))]
fn relative_32(next: u32, target: u32) -> Option<i32> {
    let delta = i128::from(target) - i128::from(next);
    i32::try_from(delta).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x64_stub_is_byte_exact() {
        let stub = build_x64(
            0x2000_0000,
            0x2000_1000,
            0x3000_0000,
            &[1, 2, 3, 4, 5, 6],
            VectorUse::default(),
        );
        let expected: &[u8] = &[
            // endbr64
            0xF3, 0x0F, 0x1E, 0xFA, //
            // sub rsp, 0x38
            0x48, 0x83, 0xEC, 0x38, //
            // mov rcx, 1
            0x48, 0xB9, 1, 0, 0, 0, 0, 0, 0, 0, //
            // mov rdx, 2
            0x48, 0xBA, 2, 0, 0, 0, 0, 0, 0, 0, //
            // mov r8, 3
            0x49, 0xB8, 3, 0, 0, 0, 0, 0, 0, 0, //
            // mov r9, 4
            0x49, 0xB9, 4, 0, 0, 0, 0, 0, 0, 0, //
            // mov rax, 5 ; mov [rsp+0x20], rax
            0x48, 0xB8, 5, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0x20, //
            // mov rax, 6 ; mov [rsp+0x28], rax
            0x48, 0xB8, 6, 0, 0, 0, 0, 0, 0, 0, 0x48, 0x89, 0x44, 0x24, 0x28, //
            // xor eax, eax
            0x31, 0xC0, //
            // call rel32: 0x2000_1000 - (0x2000_0000 + 0x50 + 5) = 0xFAB
            0xE8, 0xAB, 0x0F, 0x00, 0x00, //
            // mov [0x3000_0000], rax
            0x48, 0xA3, 0x00, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, //
            // mov rcx, 0x3000_0008 ; mov qword [rcx], 1
            0x48, 0xB9, 0x08, 0x00, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00, 0x48, 0xC7, 0x01, 0x01,
            0x00, 0x00, 0x00, //
            // xor eax, eax ; add rsp, 0x38 ; ret
            0x31, 0xC0, 0x48, 0x83, 0xC4, 0x38, 0xC3,
        ];
        assert_eq!(stub.bytes, expected);
        assert!(stub.direct_call);
        assert_eq!(stub.bytes.len(), 119);
    }

    #[test]
    fn x64_uses_an_indirect_call_when_out_of_range() {
        let stub = build_x64(
            0x2000_0000,
            0x7FFF_0000_0000,
            0x3000_0000,
            &[],
            VectorUse::default(),
        );
        assert!(!stub.direct_call);
        let xor_offset = 78;
        assert_eq!(&stub.bytes[xor_offset..xor_offset + 2], &[0x31, 0xC0]);
        let r11_offset = xor_offset + 2;
        assert_eq!(&stub.bytes[r11_offset..r11_offset + 2], &[0x49, 0xBB]);
        assert_eq!(
            &stub.bytes[r11_offset + 2..r11_offset + 10],
            &0x7FFF_0000_0000u64.to_le_bytes()
        );
        assert_eq!(
            &stub.bytes[r11_offset + 10..r11_offset + 13],
            &[0x41, 0xFF, 0xD3]
        );
    }

    #[test]
    fn x64_missing_arguments_are_zero() {
        let stub = build_x64(
            0x2000_0000,
            0x2000_1000,
            0x3000_0000,
            &[7],
            VectorUse::default(),
        );
        // rdx is argument 2 and must be zero.
        assert_eq!(&stub.bytes[18..28], &[0x48, 0xBA, 0, 0, 0, 0, 0, 0, 0, 0]);
        // r9 is argument 4 and must be zero.
        assert_eq!(&stub.bytes[38..48], &[0x49, 0xB9, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn x64_result_addresses_are_patched() {
        let stub = build_x64(
            0x2000_0000,
            0x2000_1000,
            0xDEAD_B000,
            &[],
            VectorUse::default(),
        );
        let bytes = &stub.bytes;
        let result_store = 4 + 4 + 40 + 30 + 5 + 2;
        assert_eq!(&bytes[result_store..result_store + 2], &[0x48, 0xA3]);
        assert_eq!(
            &bytes[result_store + 2..result_store + 10],
            &0xDEAD_B000u64.to_le_bytes()
        );
        let completion = result_store + 10;
        assert_eq!(&bytes[completion..completion + 2], &[0x48, 0xB9]);
        assert_eq!(
            &bytes[completion + 2..completion + 10],
            &0xDEAD_B008u64.to_le_bytes()
        );
    }

    use crate::x86_args::{self, X86Abi};

    fn x86_layout(abi: X86Abi, values: &[u64]) -> crate::x86_args::X86Layout {
        x86_args::build_classes(abi, values, &crate::types::Classes::default()).expect("layout")
    }

    #[test]
    fn x86_cdecl_six_arguments_is_byte_exact() {
        let layout = x86_layout(X86Abi::Cdecl, &[1, 2, 3, 4, 5, 6]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let expected: &[u8] = &[
            // endbr32
            0xF3, 0x0F, 0x1E, 0xFB, //
            // push ebp; mov ebp, esp; and esp, -16; sub esp, 32
            0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0x83, 0xEC, 0x20, //
            // six stack dwords at [esp+0..20]
            0xC7, 0x44, 0x24, 0x00, 1, 0, 0, 0, //
            0xC7, 0x44, 0x24, 0x04, 2, 0, 0, 0, //
            0xC7, 0x44, 0x24, 0x08, 3, 0, 0, 0, //
            0xC7, 0x44, 0x24, 0x0C, 4, 0, 0, 0, //
            0xC7, 0x44, 0x24, 0x10, 5, 0, 0, 0, //
            0xC7, 0x44, 0x24, 0x14, 6, 0, 0, 0, //
            // call rel32: 0x401000 - (0x400000 + 0x3D + 5) = 0xFBE
            0xE8, 0xBE, 0x0F, 0x00, 0x00, //
            // mov [0x0050_0000], eax ; mov [0x0050_0004], edx
            0xA3, 0x00, 0x00, 0x50, 0x00, //
            0x89, 0x15, 0x04, 0x00, 0x50, 0x00, //
            // mov dword [0x0050_0008], 1
            0xC7, 0x05, 0x08, 0x00, 0x50, 0x00, 0x01, 0x00, 0x00, 0x00, //
            // xor eax, eax ; mov esp, ebp ; pop ebp ; ret 4
            0x31, 0xC0, 0x89, 0xEC, 0x5D, 0xC2, 0x04, 0x00,
        ];
        assert_eq!(stub.bytes, expected);
        assert!(stub.direct_call);
        assert_eq!(stub.bytes.len(), 95);
    }

    #[test]
    fn x86_thiscall_puts_this_in_ecx() {
        let layout = x86_layout(X86Abi::Thiscall, &[0xAA, 1, 2]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let bytes = &stub.bytes;
        // Two stack arguments (1, 2), reservation of 16.
        assert_eq!(&bytes[10..13], &[0x83, 0xEC, 0x10]);
        assert_eq!(&bytes[13..21], &[0xC7, 0x44, 0x24, 0x00, 1, 0, 0, 0]);
        assert_eq!(&bytes[21..29], &[0xC7, 0x44, 0x24, 0x04, 2, 0, 0, 0]);
        // mov ecx, 0xAA
        assert_eq!(&bytes[29..34], &[0xB9, 0xAA, 0, 0, 0]);
        // Only the two stack arguments: `this` is not stored on the stack.
        assert!(bytes[13..29].iter().all(|&byte| byte != 0xAA));
    }

    #[test]
    fn x86_fastcall_puts_two_arguments_in_registers() {
        let layout = x86_layout(X86Abi::Fastcall, &[0x11, 0x22, 0x33]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let bytes = &stub.bytes;
        assert_eq!(&bytes[10..13], &[0x83, 0xEC, 0x10]);
        // Only argument 3 is on the stack.
        assert_eq!(&bytes[13..21], &[0xC7, 0x44, 0x24, 0x00, 0x33, 0, 0, 0]);
        // mov ecx, 0x11 ; mov edx, 0x22
        assert_eq!(&bytes[21..26], &[0xB9, 0x11, 0, 0, 0]);
        assert_eq!(&bytes[26..31], &[0xBA, 0x22, 0, 0, 0]);
    }

    #[test]
    fn x86_wide_argument_uses_two_stack_slots() {
        let classes = crate::types::Classes::default()
            .with_wide(2, &[0])
            .expect("declared");
        let layout = x86_args::build_classes(X86Abi::Cdecl, &[0x1_0000_0003, 0x2], &classes)
            .expect("layout");
        assert_eq!(layout.stack(), [3, 1, 2]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let bytes = &stub.bytes;
        assert_eq!(&bytes[10..13], &[0x83, 0xEC, 0x10]);
        assert_eq!(&bytes[13..17], &[0xC7, 0x44, 0x24, 0x00]);
        assert_eq!(&bytes[17..21], &3u32.to_le_bytes());
        assert_eq!(&bytes[21..25], &[0xC7, 0x44, 0x24, 0x04]);
        assert_eq!(&bytes[25..29], &1u32.to_le_bytes());
        assert_eq!(&bytes[29..33], &[0xC7, 0x44, 0x24, 0x08]);
        assert_eq!(&bytes[33..37], &2u32.to_le_bytes());
    }

    #[test]
    fn x86_stdcall_uses_the_stack_like_cdecl() {
        let layout = x86_layout(X86Abi::Stdcall, &[7, 8]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let bytes = &stub.bytes;
        assert_eq!(&bytes[10..13], &[0x83, 0xEC, 0x10]);
        assert_eq!(&bytes[13..21], &[0xC7, 0x44, 0x24, 0x00, 7, 0, 0, 0]);
        assert_eq!(&bytes[21..29], &[0xC7, 0x44, 0x24, 0x04, 8, 0, 0, 0]);
        // The stub restores ESP itself, so callee stack cleanup is harmless.
        assert_eq!(&bytes[bytes.len() - 2..], &[0x04, 0x00]);
    }

    #[test]
    fn x86_no_stack_arguments_skips_reservation() {
        let layout = x86_layout(X86Abi::Cdecl, &[]);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        assert_eq!(
            &stub.bytes[..13],
            &[
                0xF3, 0x0F, 0x1E, 0xFB, 0x55, 0x89, 0xE5, 0x83, 0xE4, 0xF0, 0xE8, 0xF1, 0x0F
            ]
        );
    }

    #[test]
    fn x86_uses_an_indirect_call_when_out_of_range() {
        let layout = x86_layout(X86Abi::Cdecl, &[1]);
        let stub = build_x86(0x0040_0000, 0xF000_0000, 0x0050_0000, &layout, None);
        assert!(!stub.direct_call);
        // 10-byte prefix, 3-byte reservation, 8-byte argument store.
        let call = &stub.bytes[21..];
        assert_eq!(&call[..7], &[0xB8, 0x00, 0x00, 0x00, 0xF0, 0xFF, 0xD0]);
    }

    #[test]
    fn x64_vector_arguments_and_result_are_moved_through_xmm() {
        let plain = build_x64(
            0x2000_0000,
            0x2000_1000,
            0x3000_0000,
            &[1, 2],
            VectorUse::default(),
        );
        let vectors = build_x64(
            0x2000_0000,
            0x2000_1000,
            0x3000_0000,
            &[1, 2],
            VectorUse {
                arguments: true,
                result: true,
            },
        );
        let loads: &[u8] = &[
            0x66, 0x48, 0x0F, 0x6E, 0xC1, // movq xmm0, rcx
            0x66, 0x48, 0x0F, 0x6E, 0xCA, // movq xmm1, rdx
            0x66, 0x49, 0x0F, 0x6E, 0xD0, // movq xmm2, r8
            0x66, 0x49, 0x0F, 0x6E, 0xD9, // movq xmm3, r9
        ];
        // The loads follow the six argument moves (78 bytes) and precede the
        // AL clear and the call.
        assert_eq!(&vectors.bytes[78..98], loads);
        assert_eq!(&vectors.bytes[98..100], &[0x31, 0xC0]);
        assert_eq!(vectors.bytes[100], 0xE8);
        // movq rax, xmm0 sits between the call and the result store.
        assert_eq!(&vectors.bytes[105..110], &[0x66, 0x48, 0x0F, 0x7E, 0xC0]);
        assert_eq!(&vectors.bytes[110..112], &[0x48, 0xA3]);
        assert_eq!(vectors.bytes.len(), plain.bytes.len() + 25);
        // The call displacement accounts for the longer prologue.
        let rel = i32::from_le_bytes(vectors.bytes[101..105].try_into().expect("rel32"));
        assert_eq!(0x2000_0000 + 105 + i64::from(rel), 0x2000_1000);
    }

    #[test]
    fn x86_floating_point_results_are_popped_from_st0() {
        let layout = x86_layout(X86Abi::Cdecl, &[]);
        let plain = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let double = build_x86(
            0x0040_0000,
            0x0040_1000,
            0x0050_0000,
            &layout,
            Some(Float::F64),
        );
        let single = build_x86(
            0x0040_0000,
            0x0040_1000,
            0x0050_0000,
            &layout,
            Some(Float::F32),
        );
        // 10-byte prologue, then the 5-byte call.
        assert_eq!(
            &double.bytes[15..23],
            &[0x83, 0xEC, 0x08, 0xDD, 0x1C, 0x24, 0x58, 0x5A]
        );
        assert_eq!(
            &single.bytes[15..24],
            &[0x83, 0xEC, 0x04, 0xD9, 0x1C, 0x24, 0x58, 0x31, 0xD2]
        );
        assert_eq!(double.bytes[23], 0xA3);
        assert_eq!(single.bytes[24], 0xA3);
        assert_eq!(double.bytes.len(), plain.bytes.len() + 8);
        assert_eq!(single.bytes.len(), plain.bytes.len() + 9);
    }

    #[test]
    fn x64_a_seventh_position_goes_above_the_sixth() {
        let stub = build_x64(
            0x2000_0000,
            0x2000_1000,
            0x3000_0000,
            &[1, 2, 3, 4, 5, 6, 7],
            VectorUse::default(),
        );
        // After the sixth store at 78: mov rax, 7 ; mov [rsp+0x30], rax.
        assert_eq!(&stub.bytes[78..88], &[0x48, 0xB8, 7, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&stub.bytes[88..93], &[0x48, 0x89, 0x44, 0x24, 0x30]);
        assert_eq!(&stub.bytes[93..95], &[0x31, 0xC0]);
        assert_eq!(stub.bytes.len(), 119 + 15);
    }

    #[test]
    fn x86_large_stack_images_use_32_bit_displacements() {
        use crate::structs::{MAX_STRUCT_SIZE, Scalar, StructLayout};
        use crate::types::NO_STRUCTS;

        let largest = StructLayout::new(MAX_STRUCT_SIZE, 4, &[(0, Scalar::I32)]).expect("layout");
        let classes = crate::types::Classes::default()
            .with_structs(2, [(0, largest.shape()), (1, largest.shape())])
            .expect("declared");
        let first = [0x11u8; MAX_STRUCT_SIZE];
        let second = [0x22u8; MAX_STRUCT_SIZE];
        let mut structs = NO_STRUCTS;
        structs[0] = &first;
        structs[1] = &second;
        let layout = x86_args::build(X86Abi::Cdecl, &[0, 0], &classes, &structs).expect("layout");
        assert_eq!(layout.stack().len(), 64);
        let stub = build_x86(0x0040_0000, 0x0040_1000, 0x0050_0000, &layout, None);
        let bytes = &stub.bytes;
        // sub esp, 256 needs a 32-bit immediate.
        assert_eq!(&bytes[10..16], &[0x81, 0xEC, 0x00, 0x01, 0x00, 0x00]);
        // Slot 31 at [esp+124] still has an 8-bit displacement...
        let slot31 = 16 + 31 * 8;
        assert_eq!(
            &bytes[slot31..slot31 + 8],
            &[0xC7, 0x44, 0x24, 124, 0x11, 0x11, 0x11, 0x11]
        );
        // ...and slot 32 at [esp+128] a 32-bit one.
        let slot32 = slot31 + 8;
        assert_eq!(
            &bytes[slot32..slot32 + 11],
            &[0xC7, 0x84, 0x24, 128, 0, 0, 0, 0x22, 0x22, 0x22, 0x22]
        );
        let last = slot32 + 31 * 11;
        assert_eq!(
            &bytes[last..last + 11],
            &[0xC7, 0x84, 0x24, 252, 0, 0, 0, 0x22, 0x22, 0x22, 0x22]
        );
        // The call follows directly.
        assert_eq!(bytes[last + 11], 0xE8);
    }

    #[test]
    fn the_largest_x86_stub_fits_in_one_page() {
        use crate::structs::{MAX_STRUCT_SIZE, Scalar, StructLayout};
        use crate::types::NO_STRUCTS;

        let largest = StructLayout::new(MAX_STRUCT_SIZE, 4, &[(0, Scalar::I32)]).expect("layout");
        let classes = crate::types::Classes::default()
            .with_structs(6, (0..6).map(|index| (index, largest.shape())))
            .expect("declared")
            .with_struct_result(largest.shape());
        let bytes = [0u8; MAX_STRUCT_SIZE];
        let mut structs = NO_STRUCTS;
        structs.fill(&bytes);
        let layout = x86_args::build(X86Abi::Cdecl, &[0; 6], &classes, &structs).expect("layout");
        assert_eq!(layout.stack().len(), MAX_STACK_SLOTS);
        let stub = build_x86(0x0040_0000, 0x7FFF_0000, 0x0050_0000, &layout, None);
        assert!(stub.bytes.len() <= 4096, "{} bytes", stub.bytes.len());
    }
}
