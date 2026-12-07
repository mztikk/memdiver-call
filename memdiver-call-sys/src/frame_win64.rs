//! Microsoft x64 call-frame layout in a stopped thread's stack.
//!
//! Windows `x86_64` has no red zone. At function entry the stack must satisfy
//! `RSP % 16 == 8`, the return address is at `[RSP]`, the 32-byte shadow
//! space the callee may use for its register arguments follows it, and the
//! fifth and later arguments are at `[RSP+0x28]`, `[RSP+0x30]`, and so on.

/// The four argument registers' home area above the return address.
pub(crate) const SHADOW_SPACE: u64 = 32;

/// Arguments passed in registers (`RCX`, `RDX`, `R8`, `R9`).
pub(crate) const REGISTER_ARGUMENTS: usize = 4;

/// A validated 64-bit call frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FrameLayout {
    /// Address of the return address; `frame % 16 == 8`.
    pub(crate) frame: u64,
    /// First byte after the return address, the shadow space and all stack
    /// arguments.
    pub(crate) end: u64,
}

/// Computes the highest call frame below `saved_rsp` for `argument_count`
/// arguments.
#[cfg(test)]
pub(crate) fn layout(saved_rsp: u64, argument_count: usize) -> Option<FrameLayout> {
    let stack_arguments = u64::try_from(argument_count.saturating_sub(REGISTER_ARGUMENTS)).ok()?;
    layout_above(
        saved_rsp,
        SHADOW_SPACE.checked_add(stack_arguments.checked_mul(8)?)?,
    )
}

/// Computes the highest call frame below `saved_rsp` with `above` bytes
/// above the return address: the shadow space, the stack arguments and
/// anything else the call keeps in its frame. `frame + 8`, the first byte
/// above the return address, is 16-byte aligned.
pub(crate) fn layout_above(saved_rsp: u64, above: u64) -> Option<FrameLayout> {
    // Leave room for the return address, the shadow space and the stack
    // arguments below the interrupted stack pointer.
    let top = saved_rsp.checked_sub(8)?.checked_sub(above)?;
    let frame = (top & !0xF).checked_sub(8)?;
    let end = frame.checked_add(8)?.checked_add(above)?;
    debug_assert!(
        end <= saved_rsp,
        "frame must stay below the interrupted RSP"
    );
    debug_assert_eq!(frame % 16, 8, "the callee needs RSP % 16 == 8 at entry");
    Some(FrameLayout { frame, end })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_arguments_need_only_the_shadow_space() {
        for count in 0..=REGISTER_ARGUMENTS {
            let layout = layout(0x0014_fe40, count).expect("frame");
            assert_eq!(layout.frame % 16, 8);
            assert_eq!(layout.end, layout.frame + 8 + SHADOW_SPACE);
            assert!(layout.end <= 0x0014_fe40);
        }
    }

    #[test]
    fn stack_arguments_follow_the_shadow_space() {
        let layout = layout(0x0014_fe40, 6).expect("frame");
        assert_eq!(layout.frame % 16, 8);
        assert_eq!(layout.end, layout.frame + 8 + SHADOW_SPACE + 16);
        assert!(layout.end <= 0x0014_fe40);
    }

    #[test]
    fn every_stack_pointer_alignment_keeps_the_frame_below_it() {
        for offset in 0..16 {
            let rsp = 0x0014_fe40 + offset;
            let layout = layout(rsp, 5).expect("frame");
            assert_eq!(layout.frame % 16, 8, "rsp {rsp:#x}");
            assert!(layout.end <= rsp, "rsp {rsp:#x}");
            // Alignment costs at most 16 bytes on top of the 8-byte rounding.
            assert!(rsp - layout.end < 32, "rsp {rsp:#x}");
        }
    }

    #[test]
    fn bytes_above_the_return_address_start_16_byte_aligned() {
        for above in [32, 56, 64, 400, 1000] {
            let layout = layout_above(0x0014_fe40, above).expect("frame");
            assert_eq!((layout.frame + 8) % 16, 0);
            assert_eq!(layout.end, layout.frame + 8 + above);
            assert!(layout.end <= 0x0014_fe40);
        }
    }

    #[test]
    fn a_stack_pointer_too_low_has_no_frame() {
        assert_eq!(layout(0, 0), None);
        assert_eq!(layout(40, 0), None);
        assert_eq!(layout(48, 6), None);
    }
}
