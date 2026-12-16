//! What a variable is, as far as the code shows: Dalvik registers have no types, so they
//! are worked out from how each variable is defined and used.

use crate::types as desc;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum T {
    /// nothing says
    Unknown,
    /// the constant 0: `null`, `false`, `0` or `0.0f`
    Zero,
    /// a 32-bit constant, `int` or `float`
    Narrow,
    Bool,
    Byte,
    Char,
    Short,
    Int,
    Float,
    /// a 64-bit constant, `long` or `double`
    Wide,
    Long,
    Double,
    /// a reference; the descriptor of its class or array type
    Ref(String),
}

impl T {
    /// The type of a descriptor.
    pub fn of(d: &str) -> T {
        match d.chars().next() {
            Some('Z') => T::Bool,
            Some('B') => T::Byte,
            Some('C') => T::Char,
            Some('S') => T::Short,
            Some('I') => T::Int,
            Some('F') => T::Float,
            Some('J') => T::Long,
            Some('D') => T::Double,
            Some('L' | '[') => T::Ref(d.to_string()),
            _ => T::Unknown,
        }
    }

    /// The descriptor it is declared with.
    pub fn desc(&self) -> String {
        match self {
            T::Bool => "Z".into(),
            T::Byte => "B".into(),
            T::Char => "C".into(),
            T::Short => "S".into(),
            T::Float => "F".into(),
            T::Long | T::Wide => "J".into(),
            T::Double => "D".into(),
            T::Ref(d) => d.clone(),
            T::Unknown | T::Zero | T::Narrow | T::Int => "I".into(),
        }
    }

    fn integer(&self) -> bool {
        matches!(self, T::Bool | T::Byte | T::Char | T::Short | T::Int)
    }

    /// What holds values of both. Types that cannot agree keep the first.
    pub fn join(&self, other: &T) -> T {
        use T::*;
        match (self, other) {
            (a, b) if a == b => a.clone(),
            (Unknown, x) | (x, Unknown) => x.clone(),
            (Zero, Narrow) | (Narrow, Zero) => Narrow,
            (Zero | Narrow, x) | (x, Zero | Narrow) if x.integer() || *x == Float => x.clone(),
            (Zero, r @ Ref(_)) | (r @ Ref(_), Zero) => r.clone(),
            (Wide, x @ (Long | Double)) | (x @ (Long | Double), Wide) => x.clone(),
            (Ref(a), Ref(b)) => Ref(desc::join(a, b)),
            (a, b) if a.integer() && b.integer() => Int,
            (a, _) => a.clone(),
        }
    }

    /// The type a use asks for: a variable that is not decided yet takes it, and the
    /// small integer types win over `int` (a `0` that is passed as a `boolean` is one).
    pub fn refine(&self, want: &T) -> T {
        use T::*;
        match (self, want) {
            (Unknown | Zero | Narrow, w) => {
                if (matches!(self, Zero) && matches!(w, Wide | Long | Double))
                    || (matches!(self, Narrow) && matches!(w, Ref(_)))
                {
                    self.clone()
                } else {
                    w.clone()
                }
            }
            (Int, Bool | Byte | Char | Short) => want.clone(),
            (Wide, Long | Double) => want.clone(),
            _ => self.clone(),
        }
    }
}

/// The element type of an array type.
pub(super) fn element(array: &str) -> Option<&str> {
    array.strip_prefix('[')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins() {
        assert_eq!(T::Zero.join(&T::Bool), T::Bool);
        assert_eq!(T::Narrow.join(&T::Float), T::Float);
        assert_eq!(T::Bool.join(&T::Int), T::Int);
        assert_eq!(T::Char.join(&T::Short), T::Int);
        assert_eq!(T::Wide.join(&T::Double), T::Double);
        let a = T::Ref("Ljava/lang/String;".into());
        assert_eq!(T::Zero.join(&a), a);
        assert_eq!(
            a.join(&T::Ref("Ljava/lang/Integer;".into())),
            T::Ref(desc::OBJECT.into())
        );
    }

    #[test]
    fn uses_decide_what_a_constant_is() {
        assert_eq!(T::Zero.refine(&T::Bool), T::Bool);
        assert_eq!(T::Narrow.refine(&T::Float), T::Float);
        assert_eq!(T::Int.refine(&T::Char), T::Char);
        assert_eq!(T::Float.refine(&T::Int), T::Float);
    }
}
