#[derive(Debug)]
pub struct User {
    pub name: std::ffi::CString,
    pub uid: u32,
    pub gid: u32,
}
