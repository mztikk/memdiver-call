//! Options for a remote call.

use std::time::Duration;

use memdiver::Address;
use memdiver_call_sys::{Float, Prototype, Signature, StructLayout, StructValue};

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
    struct_arguments: Vec<(usize, StructValue)>,
    struct_return: Option<StructLayout>,
    variadic: Option<usize>,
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
    /// An index may be declared once, and not also 64-bit or a struct. The
    /// list replaces any earlier floating-point declaration.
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
    ///
    /// It replaces a struct return declared before.
    #[must_use]
    pub fn with_float_return(mut self, float: Float) -> Self {
        self.float_return = Some(float);
        self.struct_return = None;
        self
    }

    /// Declares which arguments are structs passed by value, with their
    /// values.
    ///
    /// The `u64` slot of a struct argument is a placeholder and must be 0;
    /// the struct's bytes come from its [`StructValue`], laid out as the
    /// target's C compiler lays the struct out. The backend passes it the
    /// way the convention passes that struct:
    ///
    /// - `x86`: copied onto the stack, padded to a multiple of 4 bytes.
    ///   `fastcall` struct arguments, a struct `thiscall` `this`, and a
    ///   struct aligned to more than 8 bytes are refused.
    /// - Microsoft x64: a struct of 1, 2, 4 or 8 bytes as an integer in its
    ///   position, any other by the address of a 16-byte aligned copy the
    ///   backend places in the target.
    /// - SysV AMD64: up to 16 bytes in integer and vector registers by
    ///   eightbyte, larger or misaligned structs (and structs whose
    ///   registers have run out) on the stack.
    ///
    /// An index may be declared once, and not also 64-bit or floating-point.
    /// The list replaces any earlier struct declaration.
    #[must_use]
    pub fn with_struct_arguments(mut self, structs: &[(usize, StructValue)]) -> Self {
        self.struct_arguments = structs.to_vec();
        self
    }

    /// Declares that the function returns a struct of `layout` by value.
    ///
    /// Call the function with [`crate::RemoteCaller::call_struct`], which
    /// returns the struct's bytes. A struct of 1, 2, 4 or 8 bytes comes back
    /// in `EDX:EAX` or `RAX` on Windows and Wine targets; on Linux SysV
    /// returns structs of up to 16 bytes in `RAX`, `RDX`, `XMM0` and `XMM1`.
    /// Any other struct is written through a hidden pointer to a buffer the
    /// backend places in the target.
    ///
    /// This is the C convention of free functions. MSVC returns a struct
    /// from a C++ member function through a hidden pointer whatever its
    /// size; call such a function with an explicit pointer argument instead.
    /// On `x86` a `thiscall` or `fastcall` struct return, and a returned
    /// struct that holds a single `float` or `double`, are refused, because
    /// MSVC and MinGW return them differently. On `x86` a 1, 2, 4 or 8-byte
    /// struct is read from `EDX:EAX` by its size, as MSVC returns it; MinGW
    /// GCC returns some of them in memory (for example one with a 3- or
    /// 6-byte array field), which a layout of scalar fields cannot express.
    ///
    /// It replaces a floating-point return declared before.
    #[must_use]
    pub fn with_struct_return(mut self, layout: StructLayout) -> Self {
        self.struct_return = Some(layout);
        self.float_return = None;
        self
    }

    /// Declares that the function is variadic, with `fixed` named parameters
    /// before the `...`, such as `printf` with `fixed` 1.
    ///
    /// The arguments from index `fixed` on are the variadic ones. C passes a
    /// `float` through `...` as a `double`, so such an argument must be
    /// declared [`Float::F64`]. On SysV AMD64 `AL` always holds the number of
    /// vector registers used, as a variadic callee needs; on Microsoft x64
    /// every floating-point value among the first four is in its general
    /// register too. On `x86` the function must be `cdecl`.
    #[must_use]
    pub fn with_variadic(mut self, fixed: usize) -> Self {
        self.variadic = Some(fixed);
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

    /// Returns the arguments declared structs, with their values.
    #[must_use]
    pub fn struct_arguments(&self) -> &[(usize, StructValue)] {
        &self.struct_arguments
    }

    /// Returns the declared struct return layout, if any.
    #[must_use]
    pub fn struct_return(&self) -> Option<&StructLayout> {
        self.struct_return.as_ref()
    }

    /// Returns the number of named parameters of a variadic function, or
    /// `None` for a function that is not variadic.
    #[must_use]
    pub fn variadic(&self) -> Option<usize> {
        self.variadic
    }

    /// The declarations in the mechanism's form.
    pub(crate) fn signature(&self) -> Signature<'_> {
        Signature {
            wide_arguments: &self.wide_arguments,
            float_arguments: &self.float_arguments,
            float_return: self.float_return,
        }
    }

    /// The struct and variadic declarations in the mechanism's form.
    pub(crate) fn prototype(&self) -> Prototype<'_> {
        let mut prototype = Prototype::new().with_struct_arguments(&self.struct_arguments);
        if let Some(layout) = &self.struct_return {
            prototype = prototype.with_struct_return(layout);
        }
        if let Some(fixed) = self.variadic {
            prototype = prototype.with_variadic(fixed);
        }
        prototype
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
            struct_arguments: Vec::new(),
            struct_return: None,
            variadic: None,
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
        assert!(options.struct_arguments().is_empty());
        assert_eq!(options.struct_return(), None);
        assert_eq!(options.variadic(), None);
        assert_eq!(options.prototype(), Prototype::new());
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

    #[test]
    fn struct_and_variadic_declarations_reach_the_prototype() {
        use memdiver_call_sys::Scalar;

        let pair = StructLayout::new(8, 4, &[(0, Scalar::I32), (4, Scalar::I32)]).expect("layout");
        let value = StructValue::new(pair.clone(), &[1, 0, 0, 0, 2, 0, 0, 0]).expect("value");
        let options = CallOptions::new()
            .with_struct_arguments(&[(1, value.clone())])
            .with_struct_return(pair.clone())
            .with_variadic(2);
        assert_eq!(options.struct_arguments(), &[(1, value.clone())]);
        assert_eq!(options.struct_return(), Some(&pair));
        assert_eq!(options.variadic(), Some(2));
        let prototype = options.prototype();
        assert_eq!(prototype.struct_arguments(), &[(1, value)]);
        assert_eq!(prototype.struct_return(), Some(&pair));
        assert_eq!(prototype.variadic(), Some(2));

        // A float return and a struct return replace each other.
        let float = options.clone().with_float_return(Float::F32);
        assert_eq!(float.struct_return(), None);
        assert_eq!(float.float_return(), Some(Float::F32));
        let back = float.with_struct_return(pair.clone());
        assert_eq!(back.float_return(), None);
        assert_eq!(back.struct_return(), Some(&pair));
    }
}
