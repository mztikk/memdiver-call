//! Options for a remote call.

use std::time::Duration;

use memdiver::Address;
use memdiver_call_sys::{Float, Signature};

/// Default bound on the safe-point wait.
pub(crate) const DEFAULT_SAFE_POINT_TIMEOUT: Duration = Duration::from_secs(5);

/// A calling convention for a remote function.
///
/// On `x86_64`, including a 64-bit Windows target under Wine, only
/// [`CallAbi::Auto`] is valid; every other variant is rejected with
/// [`crate::Error::Unsupported`]. On Windows `x86` and on a 32-bit Windows
/// target under Wine, `Auto` means `cdecl` and the other conventions are
/// available.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CallAbi {
    /// The platform default: Microsoft `x86_64`, SysV AMD64, or 32-bit
    /// `cdecl`.
    #[default]
    Auto,
    /// 32-bit `cdecl`.
    Cdecl,
    /// 32-bit Windows `stdcall`.
    Stdcall,
    /// 32-bit Windows `thiscall` (`this` in `ECX`).
    Thiscall,
    /// 32-bit Windows `fastcall` (first two arguments in `ECX`/`EDX`).
    Fastcall,
}

impl From<CallAbi> for memdiver_call_sys::Abi {
    fn from(abi: CallAbi) -> Self {
        match abi {
            CallAbi::Auto => Self::Auto,
            CallAbi::Cdecl => Self::Cdecl,
            CallAbi::Stdcall => Self::Stdcall,
            CallAbi::Thiscall => Self::Thiscall,
            CallAbi::Fastcall => Self::Fastcall,
        }
    }
}

/// Options for a remote call.
///
/// The struct is non-exhaustive; use the builder methods to change it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CallOptions {
    abi: CallAbi,
    thread: Option<u32>,
    wide_arguments: Vec<usize>,
    float_arguments: Vec<(usize, Float)>,
    float_return: Option<Float>,
    safe_point: Option<Address>,
    safe_point_timeout: Duration,
}

impl CallOptions {
    /// Creates options with the platform default ABI, no thread override, and
    /// no safe point.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the calling convention.
    #[must_use]
    pub fn with_abi(mut self, abi: CallAbi) -> Self {
        self.abi = abi;
        self
    }

    /// Runs the call on a specific Linux thread.
    ///
    /// v1 only supports the main thread, so `tid` must equal the process PID;
    /// any other TID returns [`crate::Error::Unsupported`] before the target is
    /// touched. Windows does not support thread selection in v1 and returns
    /// [`crate::Error::Unsupported`] for any value.
    #[must_use]
    pub fn with_thread(mut self, tid: u32) -> Self {
        self.thread = Some(tid);
        self
    }

    /// Declares which arguments are 64-bit.
    ///
    /// This applies only to 32-bit `x86` targets: native Windows `x86` and a
    /// 32-bit Windows PE under Wine. Each listed argument occupies two 32-bit
    /// stack slots, low-order first, as the Microsoft x86 ABI requires; this is
    /// how a function with a `uint64_t` parameter is called. Unlisted
    /// arguments must fit in 32 bits.
    ///
    /// Register arguments cannot be wide: the `thiscall` `this` value and the
    /// two `fastcall` register arguments must be 32-bit. A list on any other
    /// target returns [`crate::Error::Unsupported`].
    #[must_use]
    pub fn with_wide_arguments(mut self, indices: &[usize]) -> Self {
        self.wide_arguments = indices.to_vec();
        self
    }

    /// Declares which arguments are `float` ([`Float::F32`]) or `double`
    /// ([`Float::F64`]).
    ///
    /// A floating-point argument carries its IEEE 754 bits in its slot: an
    /// `f32` as `u64::from(x.to_bits())`, which must fit in 32 bits, an `f64`
    /// as `x.to_bits()`. The convention decides where it goes:
    ///
    /// - `x86` (native Windows `x86`, a 32-bit PE under Wine): a stack slot
    ///   for an `f32`, two for an `f64`, low-order first. `fastcall` passes
    ///   its first two integer arguments in `ECX`/`EDX` and skips
    ///   floating-point ones; a `thiscall` `this` cannot be floating-point.
    /// - Microsoft x64 (native Windows `x86_64`, a 64-bit PE under Wine):
    ///   arguments 0-3 in `XMM0`-`XMM3` by position, then stack slots.
    /// - SysV AMD64 (native Linux `x86_64`): `XMM0` and on in order, with
    ///   integer arguments in the integer registers in their own order.
    ///
    /// An index may be declared once, and not also 64-bit. The list replaces
    /// any earlier floating-point declaration.
    #[must_use]
    pub fn with_float_arguments(mut self, floats: &[(usize, Float)]) -> Self {
        self.float_arguments = floats.to_vec();
        self
    }

    /// Declares that the function returns `float` or `double`.
    ///
    /// The call then returns the result's IEEE 754 bits instead of the
    /// integer return register: an `f32` in the low 32 bits
    /// (`f32::from_bits(result as u32)`), an `f64` in all 64
    /// (`f64::from_bits(result)`). It is read from `XMM0` on `x86_64` and
    /// from `ST0` on `x86`; on an `x86` target a function that leaves no
    /// value in `ST0` fails with [`crate::CallStatus::NoFloatResult`] where
    /// the platform can tell (a 32-bit PE under Wine).
    #[must_use]
    pub fn with_float_return(mut self, float: Float) -> Self {
        self.float_return = Some(float);
        self
    }

    /// Sets a safe point for a Wine target, 32- or 64-bit.
    ///
    /// A safe point is an instruction address in PE code that the target's
    /// main thread reaches regularly, for example the instruction after
    /// `SwapBuffers` returns or a per-frame tick entry. The backend resumes
    /// the thread until a hardware breakpoint at this address fires, then
    /// performs the call; the same breakpoint catches the return. On a 64-bit
    /// target a safe point outside a mapped 64-bit PE image is refused with
    /// [`crate::Error::InvalidAddress`] before anything is armed.
    ///
    /// Without a safe point, a Wine call is only attempted when the thread
    /// happens to be stopped in PE code (in 32-bit mode for a 32-bit target);
    /// a thread stopped in Wine's Unix-side code returns
    /// [`crate::Error::Unsupported`]. Safe points are not accepted by the
    /// native-target backends.
    #[must_use]
    pub fn with_safe_point(mut self, address: Address) -> Self {
        self.safe_point = Some(address);
        self
    }

    /// Sets how long to wait for the safe point to be reached.
    ///
    /// The default is five seconds. This bound applies only to the wait for
    /// the safe point; the call itself has no timeout.
    #[must_use]
    pub fn with_safe_point_timeout(mut self, timeout: Duration) -> Self {
        self.safe_point_timeout = timeout;
        self
    }

    /// Returns the selected calling convention.
    #[must_use]
    pub fn abi(&self) -> CallAbi {
        self.abi
    }

    /// Returns the selected Linux thread, if any.
    #[must_use]
    pub fn thread(&self) -> Option<u32> {
        self.thread
    }

    /// Returns the arguments declared as 64-bit.
    #[must_use]
    pub fn wide_arguments(&self) -> &[usize] {
        &self.wide_arguments
    }

    /// Returns the arguments declared floating-point, with their types.
    #[must_use]
    pub fn float_arguments(&self) -> &[(usize, Float)] {
        &self.float_arguments
    }

    /// Returns the declared floating-point return type, if any.
    #[must_use]
    pub fn float_return(&self) -> Option<Float> {
        self.float_return
    }

    /// The declarations in the mechanism's form.
    pub(crate) fn signature(&self) -> Signature<'_> {
        Signature {
            wide_arguments: &self.wide_arguments,
            float_arguments: &self.float_arguments,
            float_return: self.float_return,
        }
    }

    /// Returns the selected safe point, if any.
    #[must_use]
    pub fn safe_point(&self) -> Option<Address> {
        self.safe_point
    }

    /// Returns how long the safe-point wait may take.
    #[must_use]
    pub fn safe_point_timeout(&self) -> Duration {
        self.safe_point_timeout
    }
}

impl Default for CallOptions {
    fn default() -> Self {
        Self {
            abi: CallAbi::Auto,
            thread: None,
            wide_arguments: Vec::new(),
            float_arguments: Vec::new(),
            float_return: None,
            safe_point: None,
            safe_point_timeout: DEFAULT_SAFE_POINT_TIMEOUT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_platform_auto_and_no_thread() {
        let options = CallOptions::new();
        assert_eq!(options.abi(), CallAbi::Auto);
        assert_eq!(options.thread(), None);
        assert!(options.wide_arguments().is_empty());
        assert!(options.float_arguments().is_empty());
        assert_eq!(options.float_return(), None);
        assert_eq!(options.safe_point(), None);
        assert_eq!(options.safe_point_timeout(), DEFAULT_SAFE_POINT_TIMEOUT);
        assert_eq!(CallAbi::default(), CallAbi::Auto);
    }

    #[test]
    fn builder_changes_one_option_at_a_time() {
        let options = CallOptions::new().with_abi(CallAbi::Stdcall).with_thread(7);
        assert_eq!(options.abi(), CallAbi::Stdcall);
        assert_eq!(options.thread(), Some(7));
        assert_eq!(CallOptions::new().with_thread(7).abi(), CallAbi::Auto);
    }

    #[test]
    fn wide_arguments_are_configurable() {
        let options = CallOptions::new().with_wide_arguments(&[1, 3]);
        assert_eq!(options.wide_arguments(), &[1, 3]);
        assert!(CallOptions::new().wide_arguments().is_empty());
    }

    #[test]
    fn floating_point_declarations_are_configurable_and_reach_the_signature() {
        let options = CallOptions::new()
            .with_wide_arguments(&[2])
            .with_float_arguments(&[(0, Float::F32), (1, Float::F64)])
            .with_float_return(Float::F64);
        assert_eq!(
            options.float_arguments(),
            &[(0, Float::F32), (1, Float::F64)]
        );
        assert_eq!(options.float_return(), Some(Float::F64));
        let signature = options.signature();
        assert_eq!(signature.wide_arguments, &[2]);
        assert_eq!(signature.float_arguments, options.float_arguments());
        assert_eq!(signature.float_return, Some(Float::F64));
        // A new list replaces the old one.
        let replaced = options.with_float_arguments(&[(3, Float::F32)]);
        assert_eq!(replaced.float_arguments(), &[(3, Float::F32)]);
    }

    #[test]
    fn safe_point_is_configurable() {
        let options = CallOptions::new()
            .with_safe_point(Address::new(0x401000))
            .with_safe_point_timeout(Duration::from_millis(250));
        assert_eq!(options.safe_point(), Some(Address::new(0x401000)));
        assert_eq!(options.safe_point_timeout(), Duration::from_millis(250));
    }
}
