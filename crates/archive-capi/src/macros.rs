//! Small macros that keep the one-line C entry points one line.

/// Define an `extern "C"` entry point whose body runs under [`crate::guard`].
///
/// `capi! { fn name(a: *mut Handle, x: T) -> Ret, fatal_value => { body } }` — when the first
/// parameter is the archive handle `a`, a panic message is stored on it. Without a handle
/// parameter (entry functions) the panic is only mapped to `fatal_value`.
/// The body is already inside an `unsafe` block.
macro_rules! capi {
    ($(#[$m:meta])* fn $name:ident ( $a:ident : *mut Handle $(, $arg:ident : $ty:ty)* $(,)? ) -> $ret:ty, $fatal:expr => $body:block) => {
        $(#[$m])*
        #[no_mangle]
        pub unsafe extern "C" fn $name($a: *mut $crate::Handle $(, $arg: $ty)*) -> $ret {
            $crate::guard(stringify!($name), $a, $fatal, || unsafe { $body })
        }
    };
    ($(#[$m:meta])* fn $name:ident ( $a:ident : *mut Handle $(, $arg:ident : $ty:ty)* $(,)? ) $body:block) => {
        capi! { $(#[$m])* fn $name($a: *mut Handle $(, $arg : $ty)*) -> (), () => $body }
    };
    ($(#[$m:meta])* fn $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) -> $ret:ty, $fatal:expr => $body:block) => {
        $(#[$m])*
        #[no_mangle]
        pub unsafe extern "C" fn $name($($arg: $ty),*) -> $ret {
            $crate::guard(stringify!($name), ::std::ptr::null_mut(), $fatal, || unsafe { $body })
        }
    };
    ($(#[$m:meta])* fn $name:ident ( $($arg:ident : $ty:ty),* $(,)? ) $body:block) => {
        capi! { $(#[$m])* fn $name($($arg : $ty),*) -> (), () => $body }
    };
}
