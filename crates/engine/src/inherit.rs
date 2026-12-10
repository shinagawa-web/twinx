#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub enum Inherit { #[default] On, Off, Merge }

pub fn inherited<T>(how: Inherit, around: Vec<T>, own: Option<Vec<T>>) -> Vec<T> {
    match (how, own) {
        (Inherit::On, None) => around,
        (Inherit::Merge, own) => around.into_iter().chain(own.unwrap_or_default()).collect(),
        (_, own) => own.unwrap_or_default(),
    }
}
